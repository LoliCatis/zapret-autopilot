//go:build windows

// Автопилот для zapret: ставит официальный релиз Flowseal, сам ищет лучшую
// стратегию, следит за связью и меняет стратегию при обрыве.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"zapret-autopilot/flowseal"
	"zapret-autopilot/pilot"
	"zapret-autopilot/probe"
	"zapret-autopilot/release"
	"zapret-autopilot/screen"
	"zapret-autopilot/winsys"
)

var version = "0.2" // var, а не const: в проверке обновления номер подменяет сборка

const oldService = "zapret" // служба, которую ставит service.bat

// State лежит в Program Files: писать туда может только администратор.
type State struct {
	Version       string            // установленный релиз
	Approved      string            // версия, которую человек велел поставить сразу
	Rejected      map[string]string // версия: почему не подошла
	Engines       []string          // суммы winws2.exe, разрешённые человеком
	Timestamps    string            // как метки TCP стояли до нас
	PausedService bool              // мы остановили службу Flowseal
	SelfRejected  string            // версия автопилота, которая не запустилась
	Pilot         pilot.Memory
	Games         []string // можно дописать свои
	Ignore        []string // процессы, на которые паузу не ставить
}

var defaultGames = []string{"cs2.exe", "csgo.exe", "dota2.exe", "RobloxPlayerBeta.exe", "javaw.exe", "GTA5.exe",
	"VALORANT-Win64-Shipping.exe", "FortniteClient-Win64-Shipping.exe", "r5apex.exe", "TslGame.exe", "RustClient.exe",
	"EscapeFromTarkov.exe", "Overwatch.exe", "cod.exe", "RainbowSix.exe", "DayZ_x64.exe", "GenshinImpact.exe", "The Forge.exe"}

var rules = pilot.DefaultRules // в тестах короче

type app struct {
	root string
	st   State
	eng  *winsys.Engine
	w    *winsys.World
	p    *probe.Prober
	c    *release.Client
	logf *os.File
	mu   sync.Mutex

	free  func()     // отпускает место единственной копии
	stop  func()     // останавливает автопилот ради обновления самой программы
	fresh *freshSelf // готовое к установке обновление программы
}

var scr = &screen.Screen{W: os.Stdout, Console: winsys.IsConsole(), Color: winsys.Colors(), OldCls: winsys.ClearOld}

func main() {
	os.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true")
	winsys.NoQuickEdit()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "":
		menu(ctx)
		return
	case "selftest":
		if err := selftest(); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		return
	}
	scr.Title("Автопилот: " + titles[cmd])
	err := run(ctx, cmd)
	if errors.Is(err, errMoved) {
		return // окно осталось новой версии
	}
	if err != nil && ctx.Err() == nil {
		fmt.Println("\nНе вышло:", err)
	}
	if ctx.Err() == nil {
		ask("\nНажми Enter, чтобы закрыть окно.")
	}
	if err != nil {
		os.Exit(1)
	}
}

var titles = map[string]string{"check": "проверка ПК", "install": "установка zapret", "rank": "поиск лучшей стратегии",
	"try": "проба", "run": "работа", "remove": "удаление", "self": "обновление программы"}

func menu(ctx context.Context) {
	cmds := map[string]string{"1": "check", "2": "install", "3": "rank", "4": "try", "5": "run", "6": "remove", "7": "self"}
	news := make(chan string, 1)
	go func() { news <- selfNews(ctx) }()
	st := screen.Status{Version: version}
	wait := time.After(1500 * time.Millisecond) // обычно ответ успевает к первому показу
	for ctx.Err() == nil {
		select {
		case st.Update = <-news:
		case <-wait:
		}
		wait = closedTimer
		st.Zapret, st.Strategy = installed()
		scr.Menu(st)
		st.Note = ""
		a, ok := askOK("  Выбери номер (0-7): ")
		if !ok || a == "0" {
			return
		}
		cmd := cmds[a]
		switch {
		case a == "": // просто обновить экран
		case cmd == "":
			st.Note = "Такого номера нет."
		case cmd == "check":
			scr.Title("Автопилот: " + titles[cmd])
			if err := check(ctx); err != nil {
				fmt.Println("\nНе вышло:", err)
			}
			if ctx.Err() == nil {
				ask("\nНажми Enter, чтобы вернуться в меню.")
			}
		default:
			if err := winsys.Elevate(cmd); err != nil {
				st.Note = "Без прав администратора это не работает."
			} else {
				st.Note = "Пункт " + a + " открылся в отдельном окне. Закончит, нажми тут Enter."
			}
		}
	}
}

// closedTimer срабатывает сразу: ждать ответа второй раз не надо.
var closedTimer = func() <-chan time.Time { c := make(chan time.Time); close(c); return c }()

// installed читает, что стоит. Прав администратора для этого не нужно.
func installed() (zapret, strategy string) {
	var st State
	b, err := os.ReadFile(filepath.Join(os.Getenv("ProgramFiles"), "ZapretAutopilot", "state.json"))
	if err != nil || json.Unmarshal(b, &st) != nil {
		return "", ""
	}
	return st.Version, st.Pilot.Current
}

var stdin = bufio.NewReader(os.Stdin)

func ask(q string) string { s, _ := askOK(q); return s }

// askOK: false значит, что ввода больше не будет.
func askOK(q string) (string, bool) {
	fmt.Print(q)
	s, err := stdin.ReadString('\n')
	return strings.TrimSpace(s), err == nil || s != ""
}

func yes(q string) bool {
	switch strings.ToLower(ask(q + " (да/нет): ")) {
	case "да", "д", "y", "yes":
		return true
	}
	return false
}

func run(ctx context.Context, cmd string) error {
	if cmd == "check" {
		return check(ctx)
	}
	if !winsys.IsAdmin() {
		return errors.New("нужны права администратора, запусти программу без параметров и выбери пункт в меню")
	}
	free, ok := winsys.OneCopy()
	if !ok {
		return errors.New("автопилот уже открыт в другом окне, закрой его и повтори")
	}
	a, err := open()
	if err != nil {
		return err
	}
	a.free = free
	defer func() { a.logf.Close() }()
	switch cmd {
	case "install":
		return a.install(ctx)
	case "rank":
		return a.withEngine(ctx, func() error { return a.rank(ctx) })
	case "try":
		return a.withEngine(ctx, func() error { return a.try(ctx) })
	case "run":
		return a.work(ctx)
	case "remove":
		return a.remove()
	case "self":
		return a.selfNow(ctx)
	}
	return fmt.Errorf("не знаю команду %q", cmd)
}

func open() (*app, error) {
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		return nil, errors.New("не нашла папку Program Files")
	}
	a := &app{root: filepath.Join(pf, "ZapretAutopilot"), p: &probe.Prober{}, c: release.NewClient()}
	if exe, err := os.Executable(); err == nil {
		a.c.Local = filepath.Dir(exe)
	}
	if err := os.MkdirAll(filepath.Join(a.root, "releases"), 0o755); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(a.stateFile())
	if err == nil {
		if err := json.Unmarshal(b, &a.st); err != nil {
			os.Rename(a.stateFile(), a.stateFile()+".broken")
			a.st = State{}
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if a.st.Games == nil {
		a.st.Games = defaultGames
	}
	if a.st.Rejected == nil {
		a.st.Rejected = map[string]string{}
	}
	lp := filepath.Join(a.root, "autopilot.log")
	if fi, err := os.Stat(lp); err == nil && fi.Size() > 5<<20 {
		os.Rename(lp, lp+".old")
	}
	if a.logf, err = os.OpenFile(lp, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err != nil {
		return nil, err
	}
	a.eng = &winsys.Engine{LogDir: a.root}
	a.w = &winsys.World{Games: a.st.Games, Ignore: a.st.Ignore, Out: a.log}
	return a, nil
}

func (a *app) stateFile() string      { return filepath.Join(a.root, "state.json") }
func (a *app) relDir(v string) string { return filepath.Join(a.root, "releases", v) }
func (a *app) say(f string, x ...any) { a.log(fmt.Sprintf(f, x...)) }

func (a *app) log(s string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	fmt.Println(now.Format("15:04:05"), s)
	fmt.Fprintf(a.logf, "%s %s\r\n", now.Format("2006-01-02 15:04:05"), s)
}

func (a *app) save() {
	b, err := json.MarshalIndent(a.st, "", "  ")
	if err == nil {
		tmp := a.stateFile() + ".new"
		if err = os.WriteFile(tmp, b, 0o644); err == nil {
			err = os.Rename(tmp, a.stateFile())
		}
	}
	if err != nil {
		a.say("Не смогла записать память программы: %v", err)
	}
}

// ---------- 1. проверка ПК ----------

func check(ctx context.Context) error {
	var out strings.Builder
	line := func(ok bool, f string, x ...any) {
		m := "[ок] "
		if !ok {
			m = "[!]  "
		}
		s := fmt.Sprintf(f, x...)
		scr.Mark(ok, s)
		out.WriteString(m + s + "\r\n")
	}
	line(true, "%s", winsys.Version())
	ps, err := winsys.Processes()
	if err != nil {
		return err
	}
	var faceit []string
	for n := range ps {
		if strings.HasPrefix(n, "faceit") {
			faceit = append(faceit, n)
		}
	}
	sort.Strings(faceit)
	if len(faceit) > 0 {
		line(false, "Сейчас работает FACEIT: %s. Пока он открыт, обход не включится", strings.Join(faceit, ", "))
	} else {
		line(true, "FACEIT сейчас не работает")
	}
	_, run := winsys.ServiceRunning(oldService)
	others := winsys.Others()
	bypass := run || len(others) > 0
	switch {
	case run:
		line(true, "Работает служба zapret от Flowseal. Автопилот остановит её на время и вернёт при выходе")
	case len(others) > 0:
		line(false, "Уже открыт другой обход: %s. Перед автопилотом закрой его", strings.Join(others, ", "))
	default:
		line(true, "Других обходов не видно")
	}
	for _, s := range []string{"GoodbyeDPI", "discordfix_zapret", "winws1", "winws2", "AdguardSvc", "SmartByteNetworkService"} {
		if _, r := winsys.ServiceRunning(s); r {
			line(false, "Служба %s мешает обходу", s)
		}
	}
	for n := range ps {
		if strings.HasPrefix(n, "killer") || n == "adguardsvc.exe" {
			line(false, "Программа %s может мешать обходу", n)
		}
	}
	if _, r := winsys.ServiceRunning("BFE"); !r {
		line(false, "Служба базовой фильтрации Windows (BFE) выключена, без неё обход не работает")
	}
	vpn := winsys.VPN()
	if vpn != "" {
		line(false, "Включён VPN: %s. Выключи его, иначе проверка ничего не значит", vpn)
	} else {
		line(true, "VPN не включён")
	}
	if winsys.SystemProxy() {
		line(false, "В Windows включён прокси. Браузер идёт через него, и обход ему не поможет")
	}
	if winsys.MemoryIntegrity() {
		line(false, "Включена «Целостность памяти». Обычно это не мешает, но если драйвер не запустится, причина может быть тут. Не выключай её ради обхода: её может требовать FACEIT")
	}
	if ts, err := winsys.Timestamps(); err == nil {
		line(true, "Метки времени TCP: %s", ts)
	} else {
		line(false, "Метки времени TCP не прочитались: %v", err)
	}
	shared, all := 0, 0
	for _, p := range winsys.DynamicPorts() {
		line(p.Err == nil && p.Shared() == 0, "Порты Windows для программ, %s", p)
		if n := p.Shared(); n > shared {
			shared, all = n, p.Size
		}
	}
	if shared > 0 {
		line(false, "Из них %d пересекаются с портами для перебора %d-%d. Через них пойдёт примерно %.1f%% соединений, и обход на них не действует", shared, probe.LaneLo, probe.LaneHi, 100*float64(shared)/float64(all))
	}
	how := "без обхода"
	if bypass {
		how = "через обход, который уже работает"
	}
	if vpn != "" {
		how = "через VPN"
	}
	scr.Head("Что открывается " + how)
	scr.Wait("Проверяю...")
	p := &probe.Prober{}
	home := make(chan bool, 1)
	go func() { home <- p.Online(ctx) }()
	r := p.Full(ctx, false, false)
	scr.Report(r, func(n string) bool { return n != probe.YTQuic })
	out.WriteString("\r\nЧто открывается " + how + ":\r\n")
	for _, n := range probe.All {
		out.WriteString("  " + screen.Row(n, r[n]) + "\r\n")
	}
	out.WriteString("\r\n")
	fmt.Println()
	if <-home {
		line(true, "Российские сайты открываются")
	} else {
		line(false, "Российские сайты не открываются, похоже, нет интернета")
	}
	exe, _ := os.Executable()
	path := filepath.Join(filepath.Dir(exe), "otchet.txt")
	if err := os.WriteFile(path, []byte("\ufeff"+"Автопилот "+version+"\r\n"+out.String()), 0o644); err != nil {
		return fmt.Errorf("отчёт не записался: %w", err)
	}
	fmt.Println("\nОтчёт сохранён:", path)
	fmt.Println("Адресов, паролей и имён в нём нет, его можно прислать мне.")
	return nil
}

// ---------- 2. установка ----------

func (a *app) install(ctx context.Context) error {
	fmt.Println("Спрашиваю у GitHub последний релиз Flowseal...")
	in, err := a.c.Latest(ctx)
	if err != nil {
		return err
	}
	if a.st.Version != "" && !release.Newer(in.Version, a.st.Version) {
		if _, _, err := flowseal.Load(a.relDir(a.st.Version)); err == nil {
			a.say("Стоит последняя версия: %s", a.st.Version)
			return nil
		}
		a.say("Версия %s стоит, но файлы испорчены. Ставлю заново", a.st.Version)
		broken := a.relDir(in.Version)
		os.RemoveAll(broken + ".old")
		if err := os.Rename(broken, broken+".old"); err == nil {
			defer func() { // личные списки не теряем
				if _, err := os.Stat(broken); err != nil {
					os.Rename(broken+".old", broken) // не скачалось, повторим в другой раз
				} else if flowseal.CopyUserLists(broken+".old", broken) == nil {
					os.RemoveAll(broken + ".old")
				}
			}()
		}
	}
	if d := time.Since(in.Published); d < release.MinAge {
		if !yes(fmt.Sprintf("Версия %s вышла всего %d ч назад. Обычно я жду двое суток. Ставить сейчас?", in.Version, int(d.Hours()))) {
			return nil
		}
	}
	if err := a.download(ctx, in, true); err != nil {
		return err
	}
	if a.st.Version == "" || !release.Newer(in.Version, a.st.Version) {
		a.st.Version = in.Version
		a.save()
		a.say("Установлена версия %s", in.Version)
		return nil
	}
	delete(a.st.Rejected, in.Version)
	a.st.Approved = in.Version
	a.save()
	a.say("Версия %s скачана. Автопилот проверит её рядом со старой и перейдёт, если она не хуже", in.Version)
	return nil
}

// download скачивает и проверяет релиз. Папка с непроверенным релизом не остаётся.
func (a *app) download(ctx context.Context, in release.Info, canAsk bool) error {
	dir := a.relDir(in.Version)
	if _, err := os.Stat(dir); err != nil {
		a.say("Скачиваю %s", in.Version)
		if err := a.c.Fetch(ctx, in, dir); err != nil {
			return fmt.Errorf("%w.\nМожно скачать архив zapret-discord-youtube-%s.zip браузером со страницы релизов Flowseal, положить рядом с программой и повторить", err, in.Version)
		}
		a.say("Архив скачан, сумма совпала с GitHub")
	}
	sum, err := a.c.Trust(ctx, dir, a.st.Engines)
	if errors.Is(err, release.ErrEngine) && canAsk {
		a.say("%v", err)
		if yes("Так бывает сразу после обновления движка. Доверять этому файлу?") {
			a.st.Engines = append(a.st.Engines, sum)
			a.save()
			err = nil
		}
	}
	if err == nil {
		if a.st.Version != "" && a.st.Version != in.Version {
			err = flowseal.CopyUserLists(a.relDir(a.st.Version), dir)
		} else {
			err = flowseal.EnsureUserLists(dir)
		}
	}
	var bad map[string]error
	if err == nil {
		_, bad, err = flowseal.Load(dir)
	}
	if err != nil {
		os.RemoveAll(dir)
		return err
	}
	for n, e := range bad {
		a.say("Стратегию %s пропускаю: %v", n, e)
	}
	return nil
}

// ---------- общее для 3, 4, 5 ----------

// withEngine готовит ПК, а после работы возвращает всё как было.
func (a *app) withEngine(ctx context.Context, f func() error) error {
	if a.st.Version == "" {
		if err := a.install(ctx); err != nil {
			return err
		}
		if a.st.Version == "" {
			return nil
		}
	}
	if _, err := a.c.Trust(ctx, a.relDir(a.st.Version), a.st.Engines); err != nil {
		return err
	}
	confirm()
	if a.st.PausedService { // прошлый раз окно закрыли грубо
		if exists, _ := winsys.ServiceRunning(oldService); !exists {
			a.st.PausedService = false
		}
	}
	if _, r := winsys.ServiceRunning(oldService); r {
		a.say("Останавливаю службу zapret от Flowseal, верну её при выходе")
		a.st.PausedService = true
		a.save()
		if err := winsys.StopService(oldService); err != nil {
			return err
		}
		time.Sleep(time.Second)
	}
	if o := winsys.Others(); len(o) > 0 {
		a.restoreService()
		return fmt.Errorf("уже открыт другой обход: %s. Закрой его и повтори", strings.Join(o, ", "))
	}
	if ts, err := winsys.Timestamps(); err == nil && ts != "enabled" {
		if a.st.Timestamps == "" {
			a.st.Timestamps = ts
			a.save()
		}
		if err := winsys.SetTimestamps("enabled"); err != nil {
			a.say("Метки времени TCP не включились (%v), часть стратегий может не сработать", err)
		} else {
			a.say("Включила метки времени TCP, как это делает service.bat. При удалении верну")
		}
	}
	err := f()
	a.eng.StopProbe()
	if e := a.eng.StopMain(); e != nil {
		a.say("%v", e)
	}
	if e := a.eng.UnloadDriver(); e != nil {
		a.say("Драйвер WinDivert не выгрузился: %v. Перед FACEIT перезагрузи ПК", e)
	} else {
		a.say("Обход выключен, драйвер выгружен")
	}
	a.save()
	a.restoreService()
	return err
}

func (a *app) restoreService() {
	if !a.st.PausedService {
		return
	}
	if err := winsys.StartService(oldService); err != nil {
		a.say("Служба Flowseal не запустилась: %v. После перезагрузки она включится сама", err)
		return
	}
	a.st.PausedService = false
	a.save()
	a.say("Служба zapret от Flowseal снова работает")
}

func (a *app) pilot() (*pilot.Pilot, error) {
	s, bad, err := flowseal.Load(a.relDir(a.st.Version))
	if err != nil {
		return nil, err
	}
	for n, e := range bad {
		a.say("Стратегию %s пропускаю: %v", n, e)
	}
	return &pilot.Pilot{W: a.w, E: a.eng, P: a.p, R: rules(), M: &a.st.Pilot, S: s, Save: a.save, Show: a.show}, nil
}

// show рисует перебор на экране, а в журнал пишет по строке.
func (a *app) show(e pilot.Event) {
	a.mu.Lock()
	defer a.mu.Unlock()
	scr.Show(e, a.st.Pilot.Base)
	if s := e.Line(); s != "" {
		a.note(s)
	}
}

// note пишет только в журнал: на экране это уже видно.
func (a *app) note(s string) {
	fmt.Fprintf(a.logf, "%s %s\r\n", time.Now().Format("2006-01-02 15:04:05"), s)
}

// waitFree ждёт, пока закроют игру, FACEIT и VPN.
func (a *app) waitFree(ctx context.Context) error {
	last := pilot.Guard{}
	for {
		g := a.w.Guard()
		if g == (pilot.Guard{}) {
			return nil
		}
		if g != last {
			a.say("Начну, когда закроешь: %s%s%s", g.Faceit, map[bool]string{true: g.Game}[g.Faceit == ""], g.VPN)
			last = g
		}
		if err := a.w.Sleep(ctx, 3*time.Second); err != nil {
			return err
		}
	}
}

// ---------- 3. перебор ----------

func (a *app) rank(ctx context.Context) error {
	p, err := a.pilot()
	if err != nil {
		return err
	}
	if err := a.waitFree(ctx); err != nil {
		return err
	}
	wctx, cancel := a.w.Watch(ctx)
	defer cancel()
	if !a.p.Online(wctx) {
		return errors.New("российские сайты не открываются, сначала почини интернет")
	}
	a.say("Смотрю, что открывается без обхода")
	base := a.p.Full(wctx, true, false)
	if wctx.Err() != nil {
		return errors.New("прервано: открылась игра, FACEIT или VPN")
	}
	a.st.Pilot.Base = base
	if bad := base.Failed(nil); len(bad) == 0 {
		if !yes("Всё открывается и без обхода. Возможно, он уже есть на роутере. Всё равно перебирать?") {
			return nil
		}
	} else {
		a.say("Без обхода не открывается: %s", strings.Join(bad, ", "))
	}
	err = p.FullRank(wctx)
	if err != nil && !errors.Is(err, pilot.ErrNone) {
		return err
	}
	if err != nil {
		scr.Summary(nil, p.R.Tries, "")
		return err
	}
	scr.Summary(a.st.Pilot.Ranked, p.R.Tries, a.st.Pilot.Ranked[0].Name)
	a.st.Pilot.Current = a.st.Pilot.Ranked[0].Name
	a.save()
	a.note("Лучшая: " + a.st.Pilot.Current)
	return nil
}

// ---------- 4. проба отдельных портов ----------

func (a *app) try(ctx context.Context) error {
	if len(a.st.Pilot.Ranked) == 0 || a.st.Pilot.Current == "" {
		return errors.New("сначала найди лучшую стратегию, пункт 3")
	}
	p, err := a.pilot()
	if err != nil {
		return err
	}
	if err := a.waitFree(ctx); err != nil {
		return err
	}
	var cur flowseal.Strategy
	var list []flowseal.Strategy
	for _, s := range p.S {
		if s.Name == a.st.Pilot.Current {
			cur = s
		} else if len(list) < 8 {
			list = append(list, s)
		}
	}
	if cur.Name == "" {
		return errors.New("текущей стратегии нет в этой версии, повтори пункт 3")
	}
	wctx, cancel := a.w.Watch(ctx)
	defer cancel()
	if err := a.eng.StartMain(cur); err != nil {
		return err
	}
	a.say("Включена %s. Открой длинное видео на YouTube и смотри, не прервётся ли", cur.Name)
	ask("Видео играет? Нажми Enter.")
	var total, bad int
	done := make(chan struct{})
	sctx, stop := context.WithCancel(wctx)
	go func() {
		defer close(done)
		for sctx.Err() == nil {
			for _, n := range []string{probe.DCApi, probe.YTVideo} {
				if c := a.p.One(sctx, n, false); sctx.Err() == nil {
					total++
					if !c.OK {
						bad++
					}
				}
			}
			a.w.Sleep(sctx, 2*time.Second)
		}
	}()
	_, err = p.Rank(wctx, list, a.st.Pilot.Base)
	stop()
	<-done
	if err != nil && !errors.Is(err, pilot.ErrNone) {
		return err
	}
	a.say("Пока шёл перебор, рабочая связь ответила %d раз из %d", total-bad, total)
	if bad*20 > total {
		a.say("Это плохо: перебор мешает рабочей связи. Пришли мне autopilot.log")
	} else {
		a.say("Хорошо. Если и видео не прерывалось, проба удалась")
	}
	return nil
}

// ---------- 5. автопилот ----------

func (a *app) autopilot(ctx context.Context) error {
	if len(a.st.Pilot.Ranked) == 0 || a.st.Pilot.Ranked[0].Passed == 0 {
		if err := a.rank(ctx); err != nil {
			return err
		}
		if a.st.Pilot.Current == "" {
			return nil
		}
	}
	p, err := a.pilot()
	if err != nil {
		return err
	}
	p.Every = func(c context.Context) { a.update(c, p) }
	a.say("Автопилот %s включён. Закроешь окно, обход выключится", version)
	return p.Run(ctx)
}

// update сам ставит новый релиз. Зовётся, только когда нет игры, FACEIT и VPN.
func (a *app) update(ctx context.Context, p *pilot.Pilot) {
	if a.selfAuto(ctx) {
		return // сейчас перезапустимся новой версией, zapret она проверит сама
	}
	in, err := a.c.Latest(ctx)
	if err != nil {
		a.say("Обновления не проверились: %v", err)
		return
	}
	if !release.Newer(in.Version, a.st.Version) || a.st.Rejected[in.Version] != "" {
		return
	}
	if time.Since(in.Published) < release.MinAge && a.st.Approved != in.Version {
		a.say("Вышла версия %s. Жду двое суток со дня выхода, потом поставлю", in.Version)
		return
	}
	if err := a.download(ctx, in, false); err != nil {
		if errors.Is(err, release.ErrEngine) {
			a.say("В версии %s новый движок, сама его не ставлю. Выбери в меню пункт 2, если доверяешь", in.Version)
		} else {
			a.say("Обновление %s не поставила: %v", in.Version, err)
		}
		return
	}
	fresh, _, err := flowseal.Load(a.relDir(in.Version))
	if err != nil {
		a.say("Обновление %s: %v", in.Version, err)
		return
	}
	a.say("Проверяю версию %s рядом со старой", in.Version)
	ok, err := p.TryUpdate(ctx, fresh)
	switch {
	case err != nil:
		a.say("Проверка версии %s прервалась (%v), повторю позже", in.Version, err)
	case !ok:
		a.st.Rejected[in.Version] = "работает хуже старой"
		a.save()
		a.say("Версия %s работает хуже, остаюсь на %s", in.Version, a.st.Version)
	default:
		old := a.st.Version
		a.st.Version, a.st.Approved = in.Version, ""
		a.save()
		a.say("Обновила zapret: %s вместо %s", in.Version, old)
		a.cleanup(in.Version, old)
	}
}

// cleanup оставляет новую и прошлую версии.
func (a *app) cleanup(keep ...string) {
	es, _ := os.ReadDir(filepath.Join(a.root, "releases"))
	for _, e := range es {
		ok := false
		for _, k := range keep {
			ok = ok || e.Name() == k
		}
		if !ok {
			os.RemoveAll(filepath.Join(a.root, "releases", e.Name()))
		}
	}
}

// ---------- 6. удаление ----------

func (a *app) remove() error {
	if !yes("Удалить zapret, который поставила эта программа, её память и журналы?") {
		return nil
	}
	if o := winsys.Others(); len(o) == 0 {
		if err := a.eng.UnloadDriver(); err != nil {
			a.say("Драйвер не выгрузился: %v. Он исчезнет после перезагрузки", err)
		}
	}
	if a.st.Timestamps != "" {
		if err := winsys.SetTimestamps(a.st.Timestamps); err != nil {
			a.say("Метки времени TCP не вернулись: %v", err)
		}
	}
	a.restoreService()
	a.logf.Close()
	if err := os.RemoveAll(a.root); err != nil {
		return fmt.Errorf("%w. Перезагрузи ПК и повтори", err)
	}
	fmt.Println("Удалено. Сам файл программы можно выбросить в корзину.")
	return nil
}
