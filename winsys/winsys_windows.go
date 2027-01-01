// Package winsys это всё, что касается самой Windows: процессы, службы,
// сеть, права и запуск winws2.
package winsys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"zapret-autopilot/flowseal"
	"zapret-autopilot/pilot"
	"zapret-autopilot/probe"
)

// ---------- процессы ----------

// Processes отдаёт имена всех процессов маленькими буквами.
func Processes() (map[string]uint32, error) {
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	out := map[string]uint32{}
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(h, &e); err == nil; err = windows.Process32Next(h, &e) {
		out[strings.ToLower(windows.UTF16ToString(e.ExeFile[:]))] = e.ProcessID
	}
	return out, nil
}

// ---------- VPN ----------

var vpnRe = regexp.MustCompile(`(?i)amnezia|wireguard|wintun|openvpn|tap-|\btap\b|\btun\b|tun\d|vpn|warp|hamachi|happ|sing-?box|neko|v2ray|xray|hiddify|outline|tailscale|zerotier`)

// VPN возвращает имя адаптера, если дорога к YouTube или Discord идёт через VPN.
func VPN() string {
	for _, ip := range [][4]byte{{142, 250, 74, 46}, {162, 159, 135, 232}} {
		var idx uint32
		if err := windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: ip}, &idx); err != nil {
			continue
		}
		if name, desc, typ, ok := adapter(idx); ok && isVPN(name, desc, typ) {
			return name
		}
	}
	return ""
}

func isVPN(name, desc string, typ uint32) bool {
	const ppp, propVirtual, tunnel = 23, 53, 131
	return typ == ppp || typ == propVirtual || typ == tunnel || vpnRe.MatchString(name+" "+desc)
}

func adapter(idx uint32) (name, desc string, typ uint32, ok bool) {
	size := uint32(16 << 10)
	for range 4 {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_INET, windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST|windows.GAA_FLAG_SKIP_DNS_SERVER, 0, first, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			return
		}
		for a := first; a != nil; a = a.Next {
			if a.IfIndex == idx {
				return windows.UTF16PtrToString(a.FriendlyName), windows.UTF16PtrToString(a.Description), a.IfType, true
			}
		}
		return
	}
	return
}

// ---------- охрана ----------

// World это настоящие часы, охрана и журнал для pilot.
type World struct {
	Games  []string // имена процессов игр
	Ignore []string // процессы, на которые паузу не ставить
	Own    string   // наш собственный туннель: из-за него паузу не ставить
	Out    func(line string)
}

func (w *World) Now() time.Time { return time.Now() }

func (w *World) Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (w *World) Log(f string, a ...any) { w.Out(fmt.Sprintf(f, a...)) }

func (w *World) Guard() pilot.Guard {
	ps, err := Processes()
	if err != nil {
		return pilot.Guard{Game: "не вижу список процессов"} // не знаем, значит не трогаем
	}
	g := w.guard(ps)
	if g.Faceit == "" && g.Game == "" {
		if g.VPN = VPN(); w.Own != "" && g.VPN == w.Own {
			g.VPN = ""
		}
	}
	return g
}

func (w *World) guard(ps map[string]uint32) (g pilot.Guard) {
	skip := map[string]bool{}
	for _, n := range w.Ignore {
		skip[strings.ToLower(n)] = true
	}
	for n := range ps {
		if strings.HasPrefix(n, "faceit") && !skip[n] {
			g.Faceit = n
		}
	}
	for _, n := range w.Games {
		n = strings.ToLower(n)
		if _, ok := ps[n]; ok && !skip[n] {
			g.Game = n
		}
	}
	return
}

func (w *World) Watch(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		for w.Sleep(ctx, time.Second) == nil {
			if g := w.Guard(); g != (pilot.Guard{}) {
				cancel()
			}
		}
	}()
	return ctx, cancel
}

// ---------- движок ----------

// Основная копия не трогает отдельные порты, пробная трогает только их.
// Порты сравниваются в обе стороны: ответы сервера приходят на тот же порт.
func mainFilter() string {
	f := func(pr, port string) string {
		return fmt.Sprintf("(%s.%s < %d or %s.%s > %d)", pr, port, probe.LaneLo, pr, port, probe.LaneHi)
	}
	return "(outbound and (" + f("tcp", "SrcPort") + " or " + f("udp", "SrcPort") + ")) or (inbound and (" + f("tcp", "DstPort") + " or " + f("udp", "DstPort") + "))"
}

func probeFilter() string {
	f := func(pr, port string) string {
		return fmt.Sprintf("(%s.%s >= %d and %s.%s <= %d)", pr, port, probe.LaneLo, pr, port, probe.LaneHi)
	}
	return "(outbound and (" + f("tcp", "SrcPort") + " or " + f("udp", "SrcPort") + ")) or (inbound and (" + f("tcp", "DstPort") + " or " + f("udp", "DstPort") + "))"
}

// CommandLine собирает строку запуска так же, как :service_install.
func CommandLine(exe, filter, args string) string {
	return fmt.Sprintf(`"%s" --chdir --wf-raw-filter="%s" --wf-dup-check=0 %s`, exe, filter, args)
}

type proc struct {
	cmd  *exec.Cmd
	job  windows.Handle
	done chan struct{}
}

func (p *proc) alive() bool {
	if p == nil {
		return false
	}
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

func (p *proc) stop() error {
	if p == nil {
		return nil
	}
	defer windows.CloseHandle(p.job)
	if p.alive() {
		p.cmd.Process.Kill()
	}
	select {
	case <-p.done:
		return nil
	case <-time.After(5 * time.Second):
		return errors.New("winws2 не закрывается")
	}
}

// Tied это чужая программа, которую Windows закроет вместе с нашей.
type Tied struct{ p *proc }

func (t *Tied) Alive() bool { return t != nil && t.p.alive() }
func (t *Tied) Stop() error {
	if t == nil {
		return nil
	}
	return t.p.stop()
}

// StartTied запускает программу без окна и связывает её с нашей.
func StartTied(cmd *exec.Cmd) (*Tied, error) {
	p, err := tie(cmd)
	if err != nil {
		return nil, err
	}
	return &Tied{p}, nil
}

// tie кладёт процесс в «задание», которое закрывается вместе с программой.
func tie(cmd *exec.Cmd) (*proc, error) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	p := &proc{cmd: cmd, job: job, done: make(chan struct{})}
	go func() { cmd.Wait(); close(p.done) }()
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err == nil {
		err = windows.AssignProcessToJobObject(job, h)
		windows.CloseHandle(h)
	}
	if err != nil && p.alive() {
		p.stop()
		return nil, fmt.Errorf("задание Windows: %w", err)
	}
	return p, nil
}

// Engine запускает winws2. Если программу закрыть или убить, Windows сама
// закроет и winws2: оба процесса лежат в одном «задании».
type Engine struct {
	LogDir string
	Only   string        // добавка к фильтру перехвата: только эта карта, кроме сервера VPN
	Settle time.Duration // сколько ждать, что winws2 не упал сразу

	mu          sync.Mutex
	main, probe *proc
}

// narrow сужает фильтр добавкой Only.
func narrow(only, filter string) string {
	if only == "" {
		return filter
	}
	return "(" + only + ") and (" + filter + ")"
}

// errDied: winws2 запустился и тут же закрылся.
var errDied = errors.New("winws2 сразу закрылся")

// start пробует дважды: при частых перезапусках winws2 изредка закрывается
// молча, и хороший метод выпал бы из перебора зря.
func (e *Engine) start(s flowseal.Strategy, filter, log string) (*proc, error) {
	p, err := e.start1(s, filter, log)
	if errors.Is(err, errDied) {
		time.Sleep(700 * time.Millisecond)
		p, err = e.start1(s, filter, log)
	}
	return p, err
}

func (e *Engine) start1(s flowseal.Strategy, filter, log string) (*proc, error) {
	filter = narrow(e.Only, filter)
	bin := filepath.Join(s.Dir, "bin")
	exe := filepath.Join(bin, "winws2.exe")
	lf, err := os.Create(filepath.Join(e.LogDir, log))
	if err != nil {
		return nil, err
	}
	defer lf.Close()
	cmd := exec.Command(exe)
	cmd.Dir, cmd.Stdout, cmd.Stderr = bin, lf, lf
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW, CmdLine: CommandLine(exe, filter, s.Args)}
	p, err := tie(cmd)
	if err != nil {
		return nil, err
	}
	settle := e.Settle
	if settle == 0 {
		settle = 1500 * time.Millisecond
	}
	// Движок сам пишет, что начал перехват. Если пишет не сразу, ждём как раньше.
	end := time.After(settle)
	look := time.NewTicker(50 * time.Millisecond)
	defer look.Stop()
	for {
		select {
		case <-p.done:
			windows.CloseHandle(p.job)
			return nil, fmt.Errorf("%w: %s (код %d)", errDied, tail(filepath.Join(e.LogDir, log)), p.cmd.ProcessState.ExitCode())
		case <-end:
			return p, nil
		case <-look.C:
			if !ready(filepath.Join(e.LogDir, log)) {
				continue
			}
			select { // и ещё чуть-чуть: вдруг закроется сразу после этого
			case <-p.done:
			case <-time.After(200 * time.Millisecond):
				return p, nil
			}
		}
	}
}

// ready: в журнале движка есть строка о начале перехвата.
func ready(path string) bool {
	b, _ := os.ReadFile(path)
	return bytes.Contains(b, []byte("capture is started"))
}

func tail(path string) string {
	b, _ := os.ReadFile(path)
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return "без объяснений"
	}
	ls := bytes.Split(b, []byte("\n"))
	s := strings.TrimSpace(string(ls[len(ls)-1]))
	if len(s) > 200 {
		s = s[:200]
	}
	return strings.ToValidUTF8(s, "?")
}

func (e *Engine) StartMain(s flowseal.Strategy) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.main.alive() {
		return errors.New("основная копия уже работает")
	}
	p, err := e.start(s, mainFilter(), "engine.log")
	e.main = p
	return err
}

func (e *Engine) StopMain() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	err := e.main.stop()
	e.main = nil
	return err
}

func (e *Engine) MainAlive() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.main.alive()
}

func (e *Engine) StartProbe(s flowseal.Strategy) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.probe.alive() {
		return errors.New("пробная копия уже работает")
	}
	p, err := e.start(s, probeFilter(), "engine-probe.log")
	e.probe = p
	return err
}

func (e *Engine) StopProbe() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	err := e.probe.stop()
	e.probe = nil
	return err
}

// UnloadDriver останавливает драйвер WinDivert и проверяет, что он остановился.
func (e *Engine) UnloadDriver() error {
	if e.MainAlive() {
		return errors.New("сначала надо выключить обход")
	}
	e.StopProbe()
	if o := Others(); len(o) > 0 {
		return fmt.Errorf("его держит другая программа: %s", strings.Join(o, ", "))
	}
	var last error
	for _, n := range []string{"WinDivert", "WinDivert14"} {
		if err := StopService(n); err != nil {
			last = err
		}
	}
	return last
}

// Others перечисляет чужие программы обхода. Свои копии перед вызовом закрыты.
func Others() (out []string) {
	ps, _ := Processes()
	for _, n := range []string{"winws.exe", "winws2.exe", "goodbyedpi.exe", "ciadpi.exe"} {
		if _, ok := ps[n]; ok {
			out = append(out, n)
		}
	}
	return
}

// ---------- службы ----------

// ServiceRunning: exists говорит, что служба есть, running что она работает.
func ServiceRunning(name string) (exists, running bool) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return
	}
	defer windows.CloseServiceHandle(m)
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return
	}
	h, err := windows.OpenService(m, n, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return
	}
	defer windows.CloseServiceHandle(h)
	var st windows.SERVICE_STATUS
	if windows.QueryServiceStatus(h, &st) != nil {
		return true, false
	}
	return true, st.CurrentState != windows.SERVICE_STOPPED
}

// StopService останавливает службу и ждёт до 10 секунд. Нет службы, нет ошибки.
func StopService(name string) error {
	if _, run := ServiceRunning(name); !run {
		return nil
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	_, err = s.Control(svc.Stop)
	s.Close() // открытая ручка мешает драйверу исчезнуть
	if err != nil {
		if _, run := ServiceRunning(name); !run {
			return nil
		}
		return err
	}
	for range 50 {
		time.Sleep(200 * time.Millisecond)
		if _, run := ServiceRunning(name); !run {
			return nil
		}
	}
	return fmt.Errorf("служба %s не остановилась", name)
}

// StartService запускает службу.
func StartService(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer s.Close()
	return s.Start()
}

// ---------- система ----------

// IsAdmin говорит, есть ли права администратора.
func IsAdmin() bool { return windows.GetCurrentProcessToken().IsElevated() }

// Elevate запускает программу ещё раз с правами администратора.
func Elevate(arg string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	v, _ := windows.UTF16PtrFromString("runas")
	f, _ := windows.UTF16PtrFromString(exe)
	a, _ := windows.UTF16PtrFromString(arg)
	d, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	return windows.ShellExecute(0, v, f, a, d, windows.SW_SHOWNORMAL)
}

// OneCopy не даёт запустить два автопилота сразу. free освобождает место для
// новой версии при обновлении.
func OneCopy() (free func(), ok bool) {
	n, _ := windows.UTF16PtrFromString(`Global\ZapretAutopilot`)
	h, err := windows.CreateMutex(nil, false, n)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		windows.CloseHandle(h)
		return nil, false
	}
	return func() { windows.CloseHandle(h) }, true
}

// Colors включает цвет в консоли. Старая консоль его не умеет, тогда false.
func Colors() bool {
	h, err := windows.GetStdHandle(windows.STD_OUTPUT_HANDLE)
	var m uint32
	if err != nil || windows.GetConsoleMode(h, &m) != nil {
		return false
	}
	return windows.SetConsoleMode(h, m|windows.ENABLE_PROCESSED_OUTPUT|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) == nil
}

// IsConsole: вывод идёт в окно, а не в файл.
func IsConsole() bool {
	h, err := windows.GetStdHandle(windows.STD_OUTPUT_HANDLE)
	var m uint32
	return err == nil && windows.GetConsoleMode(h, &m) == nil
}

// ClearOld чистит окно старой консоли, которая не знает управляющих кодов.
func ClearOld() {
	c := exec.Command("cmd.exe", "/c", "cls")
	c.Stdout = os.Stdout
	c.Run()
}

// NoQuickEdit выключает выделение мышью: щелчок по окну замораживал бы программу.
func NoQuickEdit() {
	h, err := windows.GetStdHandle(windows.STD_INPUT_HANDLE)
	var m uint32
	if err != nil || windows.GetConsoleMode(h, &m) != nil {
		return
	}
	windows.SetConsoleMode(h, m&^windows.ENABLE_QUICK_EDIT_MODE|windows.ENABLE_EXTENDED_FLAGS)
}

// Version отдаёт версию Windows.
func Version() string {
	v := windows.RtlGetVersion()
	n := "10"
	if v.BuildNumber >= 22000 {
		n = "11"
	}
	return fmt.Sprintf("Windows %s, сборка %d", n, v.BuildNumber)
}

// MemoryIntegrity: включена ли «Целостность памяти».
func MemoryIntegrity() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("Enabled")
	return err == nil && v == 1
}

// SystemProxy отдаёт прокси Windows, если он включён.
func SystemProxy() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("ProxyEnable")
	return err == nil && v == 1
}

var tsRe = regexp.MustCompile(`(?im)timestamps.*?:\s*(\w+)`)

// Timestamps читает метки времени TCP: enabled, disabled, allowed. Части
// стратегий они нужны, service.bat включает их при каждом запуске.
func Timestamps() (string, error) {
	c := exec.Command("cmd.exe")
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CmdLine: `cmd.exe /c "chcp 437>nul & netsh interface tcp show global"`}
	b, err := c.Output()
	if err != nil {
		return "", err
	}
	return parseTimestamps(string(b))
}

// Ports это порты, которые Windows раздаёт программам для исходящих соединений.
type Ports struct {
	Proto       string // tcp или udp
	Start, Size int
	Err         error
}

func (p Ports) String() string {
	if p.Err != nil {
		return fmt.Sprintf("%s: не прочитались (%v)", p.Proto, p.Err)
	}
	return fmt.Sprintf("%s: начало %d, количество %d (%d-%d)", p.Proto, p.Start, p.Size, p.Start, p.Start+p.Size-1)
}

// Shared говорит, сколько портов из отложенных для перебора Windows раздаёт и
// другим программам. Их соединения с этих портов идут мимо обхода. Обычно
// Windows раздаёт 49152-65535 и таких портов нет.
func (p Ports) Shared() int {
	if p.Err != nil {
		return 0
	}
	return max(0, min(p.Start+p.Size-1, probe.LaneHi)-max(p.Start, probe.LaneLo)+1)
}

// DynamicPorts читает диапазоны tcp и udp.
func DynamicPorts() (out []Ports) {
	for _, pr := range []string{"tcp", "udp"} {
		c := exec.Command("netsh", "interface", "ipv4", "show", "dynamicport", pr)
		c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		b, err := c.Output()
		p := Ports{Proto: pr, Err: err}
		if err == nil {
			p = parsePorts(pr, string(b))
		}
		out = append(out, p)
	}
	return
}

var portsRe = regexp.MustCompile(`:\s*(\d+)`)

func parsePorts(proto, s string) Ports {
	m := portsRe.FindAllStringSubmatch(s, -1)
	if len(m) != 2 {
		return Ports{Proto: proto, Err: errors.New("не поняла ответ netsh")}
	}
	p := Ports{Proto: proto}
	p.Start, _ = strconv.Atoi(m[0][1])
	p.Size, _ = strconv.Atoi(m[1][1])
	return p
}

func parseTimestamps(s string) (string, error) {
	m := tsRe.FindStringSubmatch(s)
	if m == nil {
		return "", errors.New("не поняла ответ netsh")
	}
	return strings.ToLower(m[1]), nil
}

// SetTimestamps меняет метки времени TCP.
func SetTimestamps(v string) error {
	switch v {
	case "enabled", "disabled", "allowed", "default":
	default:
		return fmt.Errorf("странное значение %q", v)
	}
	c := exec.Command("netsh", "interface", "tcp", "set", "global", "timestamps="+v)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return c.Run()
}
