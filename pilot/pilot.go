// Package pilot решает, какую стратегию держать и когда её менять.
// С Windows и сетью он работает только через интерфейсы, поэтому вся логика
// проверяется тестами на выдуманных поломках.
package pilot

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"zapret-autopilot/flowseal"
	"zapret-autopilot/probe"
)

// Guard это то, что запрещает трогать связь.
type Guard struct {
	Faceit string // имя процесса: обход надо выключить совсем
	Game   string // имя процесса: ничего не менять
	VPN    string // имя адаптера: ничего не мерить и не менять
}

// Engine запускает winws2.
type Engine interface {
	StartMain(s flowseal.Strategy) error
	StopMain() error
	MainAlive() bool
	StartProbe(s flowseal.Strategy) error // отдельные порты, основную не трогает
	StopProbe() error
	UnloadDriver() error
}

// Prober проверяет сайты.
type Prober interface {
	One(ctx context.Context, name string, lane bool) probe.Check
	Full(ctx context.Context, lane, withSpeed bool) probe.Report
	Online(ctx context.Context) bool
}

// World это часы, охрана и журнал.
type World interface {
	Now() time.Time
	Sleep(ctx context.Context, d time.Duration) error
	Guard() Guard
	// Watch отменяет работу в ту же секунду, как открылись игра, FACEIT или VPN.
	Watch(ctx context.Context) (context.Context, context.CancelFunc)
	Log(format string, a ...any)
}

// Rules это пороги из плана.
type Rules struct {
	Tick, Check, Recheck  time.Duration
	Fails                 int
	Probation             time.Duration
	Cooldown              time.Duration
	MaxPerHour            int
	FullEvery, WeeklyFull time.Duration
	Finalists, Tries      int
	Between               time.Duration
	FirstUpdate, Update   time.Duration
}

func DefaultRules() Rules {
	return Rules{
		Tick: 3 * time.Second, Check: time.Minute, Recheck: 10 * time.Second, Fails: 3,
		Probation: 2 * time.Minute, Cooldown: 10 * time.Minute, MaxPerHour: 3,
		FullEvery: 6 * time.Hour, WeeklyFull: 7 * 24 * time.Hour,
		Finalists: 5, Tries: 5, Between: 500 * time.Millisecond,
		FirstUpdate: 5 * time.Minute, Update: 12 * time.Hour,
	}
}

// Score это место стратегии в рейтинге.
type Score struct {
	Name   string
	Passed int // сколько попыток из Rules.Tries прошли целиком
	Quic   int
	KBps   int64
	Ms     int64
	Failed []string // что не открылось в последней попытке
}

// Memory сохраняется на диск.
type Memory struct {
	Current  string       // что включено или включать первой
	LastGood string       // последняя, прошедшая испытание
	Ranked   []Score      // лучшие впереди
	LastFull time.Time    // последний полный перебор
	Switches []time.Time  // смены за последний час
	Base     probe.Report // что открывалось без обхода
}

// Pilot ведёт основную стратегию.
type Pilot struct {
	W     World
	E     Engine
	P     Prober
	R     Rules
	M     *Memory
	S     []flowseal.Strategy
	Save  func()
	Every func(ctx context.Context) // обновление; зовётся раз в R.Update, если ничего не мешает
	Show  func(Event)               // показывает перебор на экране; nil: строки идут в журнал

	turn                  int
	nextCheck, nextUpdate time.Time
	retryAfter            time.Time
	crashes               []time.Time
	up                    bool // мы сами включили основную и не выключали
	said                  string
	misses                int
}

// Stage это место в переборе.
type Stage int

const (
	Testing   Stage = iota // начали проверять стратегию N из Of
	Tested                 // проверили: Report или Err
	Final                  // стратегия вышла в финал, N из Of
	FinalTry               // попытка Try из Tries в финале: Bad или Err
	FinalDone              // финал стратегии закончен: Score
)

// Event рассказывает экрану, что происходит в переборе.
type Event struct {
	Stage      Stage
	N, Of      int
	Try, Tries int
	Name       string
	Report     probe.Report
	Bad        []string // что из важного не открылось
	Err        error    // движок не запустился
	Score      Score
}

// tell показывает событие и пишет короткую строку в журнал.
func (p *Pilot) tell(e Event) {
	if p.Show != nil {
		p.Show(e)
		return
	}
	if s := e.Line(); s != "" {
		p.W.Log("%s", s)
	}
}

// Line это событие одной строкой, для журнала.
func (e Event) Line() string {
	switch {
	case e.Stage == Tested && e.Err != nil:
		return fmt.Sprintf("  %d из %d  %s: не запустилась (%v)", e.N, e.Of, e.Name, e.Err)
	case e.Stage == Tested && len(e.Bad) == 0:
		return fmt.Sprintf("  %d из %d  %s: всё открылось", e.N, e.Of, e.Name)
	case e.Stage == Tested:
		return fmt.Sprintf("  %d из %d  %s: не открылось %d (%s)", e.N, e.Of, e.Name, len(e.Bad), join(e.Bad))
	case e.Stage == FinalDone:
		return fmt.Sprintf("  финал  %s: %d из %d, скорость %s", e.Name, e.Score.Passed, e.Tries, Speed(e.Score.KBps))
	}
	return ""
}

var (
	errStopped = errors.New("перебор прерван")
	// ErrNone значит, что ни одна стратегия не подошла.
	ErrNone = errors.New("ни одна стратегия не открыла всё нужное")
)

func (p *Pilot) find(name string) (flowseal.Strategy, bool) {
	for _, s := range p.S {
		if s.Name == name {
			return s, true
		}
	}
	return flowseal.Strategy{}, false
}

// say пишет в журнал, только если состояние изменилось.
func (p *Pilot) say(format string, a ...any) {
	if s := fmt.Sprintf(format, a...); s != p.said {
		p.said = s
		p.W.Log("%s", s)
	}
}

func (g Guard) busy() string {
	switch {
	case g.Faceit != "":
		return "открыт FACEIT (" + g.Faceit + ")"
	case g.Game != "":
		return "открыта игра (" + g.Game + ")"
	case g.VPN != "":
		return "включён VPN (" + g.VPN + ")"
	}
	return ""
}

// Rank перебирает стратегии на отдельных портах. Основная копия, если она
// запущена, продолжает работать.
func (p *Pilot) Rank(ctx context.Context, list []flowseal.Strategy, base probe.Report) ([]Score, error) {
	defer p.E.StopProbe()
	// broke: движок с этой стратегией не запустился, остальным это не мешает.
	try := func(s flowseal.Strategy, speed bool) (r probe.Report, broke, err error) {
		if b := p.W.Guard().busy(); b != "" {
			return nil, nil, fmt.Errorf("%w: %s", errStopped, b)
		}
		if err := p.E.StartProbe(s); err != nil {
			return probe.Report{}, err, ctx.Err()
		}
		r = p.P.Full(ctx, true, speed)
		if err := p.E.StopProbe(); err != nil {
			return nil, nil, err
		}
		if ctx.Err() != nil { // прервали посреди проверки: такой итог не показываем
			return nil, nil, ctx.Err()
		}
		return r, nil, p.W.Sleep(ctx, p.R.Between)
	}
	type cand struct {
		s   flowseal.Strategy
		r   probe.Report
		bad int
		ms  int64
	}
	var cs []cand
	mainOK := p.E.MainAlive() && p.P.One(ctx, probe.DCApi, false).OK
	for i, s := range list {
		p.tell(Event{Stage: Testing, N: i + 1, Of: len(list), Name: s.Name})
		r, broke, err := try(s, false)
		if err != nil {
			return nil, err
		}
		bad := r.Failed(base)
		p.tell(Event{Stage: Tested, N: i + 1, Of: len(list), Name: s.Name, Report: r, Bad: bad, Err: broke})
		cs = append(cs, cand{s, r, len(bad), total(r)})
		if (i+1)%6 == 0 {
			if !p.P.Online(ctx) {
				return nil, fmt.Errorf("%w: пропал интернет", errStopped)
			}
			// Перебор мог разозлить фильтр провайдера. Тогда сразу прекращаем.
			if mainOK && !p.P.One(ctx, probe.DCApi, false).OK && !p.P.One(ctx, probe.DCApi, false).OK {
				return nil, fmt.Errorf("%w: рабочая стратегия перестала отвечать", errStopped)
			}
		}
	}
	sort.SliceStable(cs, func(i, j int) bool {
		if cs[i].bad != cs[j].bad {
			return cs[i].bad < cs[j].bad
		}
		return cs[i].ms < cs[j].ms
	})
	if len(cs) > p.R.Finalists {
		cs = cs[:p.R.Finalists]
	}
	finals := 0
	for _, c := range cs {
		if c.bad == 0 {
			finals++
		}
	}
	var out []Score
	for i, c := range cs {
		if c.bad > 0 {
			out = append(out, Score{Name: c.s.Name, Ms: c.ms, Failed: c.r.Failed(base)})
			continue
		}
		p.tell(Event{Stage: Final, N: i + 1, Of: finals, Name: c.s.Name})
		sc := Score{Name: c.s.Name, Passed: 1, Ms: c.ms}
		if c.r[probe.YTQuic].OK {
			sc.Quic = 1
		}
		for n := 1; n < p.R.Tries; n++ {
			r, broke, err := try(c.s, n == 1)
			if err != nil {
				return nil, err
			}
			p.tell(Event{Stage: FinalTry, Try: n + 1, Tries: p.R.Tries, Name: c.s.Name, Report: r, Bad: r.Failed(base), Err: broke})
			if r.Pass(base) {
				sc.Passed++
			} else {
				sc.Failed = r.Failed(base)
			}
			if r[probe.YTQuic].OK {
				sc.Quic++
			}
			sc.KBps = max(sc.KBps, r[probe.YTSpeed].KBps)
			sc.Ms += total(r)
		}
		sc.Ms /= int64(p.R.Tries)
		p.tell(Event{Stage: FinalDone, Tries: p.R.Tries, Name: sc.Name, Score: sc})
		out = append(out, sc)
	}
	sort.SliceStable(out, func(i, j int) bool { return better(out[i], out[j]) })
	if len(out) == 0 || out[0].Passed == 0 {
		return out, ErrNone
	}
	return out, nil
}

// Speed пишет скорость словами.
func Speed(k int64) string {
	if k <= 0 {
		return "не измерена"
	}
	return fmt.Sprintf("%.1f Мбит/с", float64(k)*8/1000)
}

func better(a, b Score) bool {
	if a.Passed != b.Passed {
		return a.Passed > b.Passed
	}
	if (a.Passed == 0) && len(a.Failed) != len(b.Failed) {
		return len(a.Failed) < len(b.Failed)
	}
	if a.Quic != b.Quic {
		return a.Quic > b.Quic
	}
	// Разница меньше 20% это шум.
	if a.KBps*5 > b.KBps*6 || b.KBps*5 > a.KBps*6 {
		return a.KBps > b.KBps
	}
	return a.Ms < b.Ms
}

func total(r probe.Report) (ms int64) {
	for _, n := range probe.Required {
		ms += r[n].Ms
	}
	return
}

func join(s []string) string {
	out := ""
	for i, x := range s {
		if i > 0 {
			out += ", "
		}
		out += x
	}
	return out
}

// FullRank перебирает всё и запоминает рейтинг. Текущую не меняет.
func (p *Pilot) FullRank(ctx context.Context) error {
	p.W.Log("Перебираю стратегии: %d штук", len(p.S))
	// Сначала те, что раньше были лучшими.
	list := make([]flowseal.Strategy, 0, len(p.S))
	seen := map[string]bool{}
	for _, sc := range p.M.Ranked {
		if s, ok := p.find(sc.Name); ok && !seen[s.Name] {
			list, seen[s.Name] = append(list, s), true
		}
	}
	for _, s := range p.S {
		if !seen[s.Name] {
			list = append(list, s)
		}
	}
	ranked, err := p.Rank(ctx, list, p.M.Base)
	if errors.Is(err, errStopped) || ctx.Err() != nil {
		return err
	}
	p.M.LastFull = p.W.Now()
	if err == nil || len(p.M.Ranked) == 0 { // всё лежит: прежний рейтинг полезнее
		p.M.Ranked = ranked
	}
	p.Save()
	return err
}

// Run держит связь, пока не отменят ctx.
func (p *Pilot) Run(ctx context.Context) error {
	p.nextUpdate = p.W.Now().Add(p.R.FirstUpdate)
	for ctx.Err() == nil {
		if err := p.Step(ctx); err != nil && ctx.Err() == nil {
			return err
		}
		if p.W.Sleep(ctx, p.R.Tick) != nil {
			break
		}
	}
	return p.E.StopMain()
}

// Step это один шаг слежения.
func (p *Pilot) Step(ctx context.Context) error {
	g := p.W.Guard()
	if g.Faceit != "" {
		if p.E.MainAlive() {
			p.up = false
			if err := p.E.StopMain(); err != nil {
				return err
			}
			if err := p.E.UnloadDriver(); err != nil {
				p.W.Log("ВНИМАНИЕ: драйвер не выгрузился (%v). Не заходи в матч, перезагрузи ПК", err)
			}
		}
		p.say("Пауза: %s. Обход выключен", g.busy())
		return nil
	}
	if b := g.busy(); b != "" {
		if p.E.MainAlive() {
			p.say("Ничего не трогаю: %s. Обход работает", b)
		} else {
			p.say("Жду, обход не включён: %s", b)
		}
		p.nextCheck = p.W.Now().Add(p.R.Check)
		return nil
	}
	outer := ctx
	ctx, cancel := p.W.Watch(outer)
	defer cancel()
	if !p.E.MainAlive() {
		return p.start(ctx)
	}
	now := p.W.Now()
	if now.Before(p.nextCheck) {
		return nil
	}
	name := probe.Required[p.turn%len(probe.Required)]
	p.turn++
	p.nextCheck = now.Add(p.R.Check)
	c := p.P.One(ctx, name, false)
	for i := 1; !c.OK && i < p.R.Fails; i++ {
		if err := p.W.Sleep(ctx, p.R.Recheck); err != nil {
			return nil
		}
		c = p.P.One(ctx, name, false)
	}
	switch {
	case ctx.Err() != nil:
		return nil
	case !c.OK && !p.P.Online(ctx):
		p.say("Интернета нет совсем, стратегия ни при чём. Жду")
		return nil
	case !c.OK:
		p.say("Обрыв: %s (%s)", name, c.Detail)
		return p.broken(ctx)
	}
	p.misses = 0
	p.say("Работает: %s", p.M.Current)
	if p.Every != nil && now.After(p.nextUpdate) {
		p.nextUpdate = now.Add(p.R.Update)
		p.Every(ctx)
		return nil
	}
	if h := now.Hour(); h >= 3 && h < 6 && now.Sub(p.M.LastFull) > p.R.WeeklyFull {
		if err := p.FullRank(ctx); err != nil {
			p.W.Log("Недельный перебор не закончен: %v", err)
			p.M.LastFull = p.M.LastFull.Add(24 * time.Hour)
		}
	}
	return nil
}

func (p *Pilot) start(ctx context.Context) error {
	now := p.W.Now()
	keep := p.crashes[:0]
	for _, t := range p.crashes {
		if now.Sub(t) < 10*time.Minute {
			keep = append(keep, t)
		}
	}
	p.crashes = keep
	if p.up {
		p.W.Log("winws2 закрылся сам, включаю снова")
		p.crashes = append(p.crashes, now)
		p.up = false
	}
	if len(p.crashes) >= 4 {
		return errors.New("winws2 запускался и падал уже 4 раза за 10 минут. Посмотри журнал движка engine.log")
	}
	s, ok := p.find(p.M.Current)
	if !ok {
		if len(p.M.Ranked) == 0 {
			return ErrNone
		}
		if s, ok = p.find(p.M.Ranked[0].Name); !ok {
			return fmt.Errorf("стратегии %q нет в этой версии", p.M.Ranked[0].Name)
		}
		p.M.Current = s.Name
	}
	if err := p.E.StartMain(s); err != nil {
		p.W.Log("Не запустилась %s: %v", s.Name, err)
		p.crashes = append(p.crashes, now)
		p.W.Sleep(ctx, p.R.Recheck)
		return nil
	}
	p.up = true
	p.say("Включила: %s", s.Name)
	p.nextCheck = now.Add(p.R.Recheck)
	p.Save()
	return nil
}

func (p *Pilot) recent() int {
	now := p.W.Now()
	keep := p.M.Switches[:0]
	for _, t := range p.M.Switches {
		if now.Sub(t) < time.Hour {
			keep = append(keep, t)
		}
	}
	p.M.Switches = keep
	return len(keep)
}

// broken ищет замену: сначала запасные, потом, если давно не было, полный перебор.
func (p *Pilot) broken(ctx context.Context) error {
	now := p.W.Now()
	if now.Before(p.retryAfter) {
		return nil
	}
	if p.recent() >= p.R.MaxPerHour {
		p.say("За час уже %d смены, больше не дёргаю. Попробую позже", p.R.MaxPerHour)
		p.retryAfter = p.M.Switches[0].Add(time.Hour)
		return nil
	}
	before := p.P.Full(ctx, false, false)
	if before.Pass(p.M.Base) {
		return nil // само починилось
	}
	try := func() (bool, error) {
		for _, sc := range p.M.Ranked {
			s, ok := p.find(sc.Name)
			if !ok || s.Name == p.M.Current {
				continue
			}
			if b := p.W.Guard().busy(); b != "" {
				return true, nil
			}
			if err := p.E.StartProbe(s); err != nil {
				continue
			}
			r := p.P.Full(ctx, true, false)
			if err := p.E.StopProbe(); err != nil {
				return false, err
			}
			if ctx.Err() != nil {
				return true, nil
			}
			if len(r.Failed(p.M.Base)) < len(before.Failed(p.M.Base)) {
				kept, err := p.Switch(ctx, s, len(before.Failed(p.M.Base))-1)
				if !kept {
					p.demote(s.Name)
				}
				return true, err
			}
			p.W.Log("  запасная %s не лучше", s.Name)
		}
		return false, nil
	}
	done, err := try()
	if done || err != nil {
		return err
	}
	if now.Sub(p.M.LastFull) >= p.R.FullEvery {
		if err := p.FullRank(ctx); err != nil && !errors.Is(err, ErrNone) {
			p.W.Log("Перебор не закончен: %v", err)
		} else if done, err := try(); done || err != nil {
			return err
		}
	}
	wait := min(p.R.Cooldown<<min(p.misses, 6), 2*time.Hour)
	p.misses++
	p.say("Лучше текущей сейчас ничего нет. Проверю снова через %d минут", int(wait.Minutes()))
	p.retryAfter = p.W.Now().Add(wait)
	return nil
}

// demote ставит неудачную стратегию в конец запасных.
func (p *Pilot) demote(name string) {
	for i, sc := range p.M.Ranked {
		if sc.Name == name {
			p.M.Ranked = append(append(p.M.Ranked[:i:i], p.M.Ranked[i+1:]...), sc)
			p.Save()
			return
		}
	}
}

// Switch включает s на испытание. Если не открывается больше чем allow
// проверок, возвращает прежнюю. Отвечает, осталась ли новая.
func (p *Pilot) Switch(ctx context.Context, s flowseal.Strategy, allow int) (bool, error) {
	if p.W.Guard().busy() != "" || ctx.Err() != nil {
		return true, nil // игру могли открыть секунду назад, новую не виним
	}
	old, hadOld := p.find(p.M.Current)
	back := func(why string) (bool, error) {
		p.W.Log("%s: %s, возвращаю %s", s.Name, why, old.Name)
		p.up = false
		if err := p.E.StopMain(); err != nil {
			return false, err
		}
		p.M.Current = old.Name
		p.Save()
		err := p.E.StartMain(old)
		p.up = err == nil
		return false, err
	}
	p.up = false
	if err := p.E.StopMain(); err != nil {
		return false, err
	}
	if err := p.E.StartMain(s); err != nil {
		if hadOld {
			return back(fmt.Sprintf("не запустилась (%v)", err))
		}
		return false, err
	}
	p.up = true
	p.M.Current = s.Name
	p.M.Switches = append(p.M.Switches, p.W.Now())
	p.retryAfter = p.W.Now().Add(p.R.Cooldown)
	if s.Name == old.Name {
		p.say("Включила %s из другой версии, испытываю", s.Name)
	} else {
		p.say("Включила %s вместо %s, испытываю", s.Name, old.Name)
	}
	p.Save()
	for range 4 {
		if p.W.Sleep(ctx, p.R.Probation/4) != nil {
			return true, nil // помешала игра или выход, обычный шаг разберётся
		}
		bad := 0
		for range 2 { // одна осечка ещё не поломка
			after := p.P.Full(ctx, false, false)
			if bad = len(after.Failed(p.M.Base)); bad <= allow {
				break
			}
		}
		if ctx.Err() != nil || (bad > allow && !p.P.Online(ctx)) {
			return true, nil
		}
		if bad > allow && hadOld {
			return back("на деле не лучше")
		}
	}
	p.M.LastGood = s.Name
	p.Save()
	p.say("Работает: %s", s.Name)
	return true, nil
}

// TryUpdate проверяет стратегии нового релиза рядом со старым и переходит на
// него, только если лучшая из прежних проходит все попытки.
func (p *Pilot) TryUpdate(ctx context.Context, fresh []flowseal.Strategy) (bool, error) {
	var list []flowseal.Strategy
	want := []string{p.M.Current}
	for _, sc := range p.M.Ranked {
		if sc.Name != p.M.Current {
			want = append(want, sc.Name)
		}
	}
	for _, n := range want {
		for _, s := range fresh {
			if s.Name == n {
				list = append(list, s)
			}
		}
	}
	if len(list) == 0 {
		list = fresh
	}
	ranked, err := p.Rank(ctx, list, p.M.Base)
	if err != nil {
		if errors.Is(err, ErrNone) {
			return false, nil
		}
		return false, err
	}
	if ranked[0].Passed < p.R.Tries {
		return false, nil
	}
	for _, s := range list {
		if s.Name != ranked[0].Name {
			continue
		}
		kept, err := p.Switch(ctx, s, 0)
		if err != nil || !kept {
			return false, err
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		p.S, p.M.Ranked = fresh, ranked
		p.Save()
		return true, nil
	}
	return false, nil
}
