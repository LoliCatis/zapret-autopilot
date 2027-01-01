// Package core связывает VPN и запрет: решает, что сейчас должно работать, и
// приводит компьютер к этому состоянию.
package core

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"zapretvpn/engine"
	"zapretvpn/netif"
)

// Core это вся программа без окна.
type Core struct {
	Dir  string // папка программы
	HTTP *http.Client

	mu    sync.Mutex // st, sec, want, v
	st    settings
	sec   secrets
	want  bool
	v     live
	reset bool // перебрать методы заново
	logs  []string
	logf  *os.File
	logMu sync.Mutex
	wake  chan struct{}
	quit  context.CancelFunc
	done  chan struct{}
	// liveAPI не пуст, пока включён туннель. Под замком mu.
	liveAPI *engine.API

	// Ниже только для рабочего потока.
	card    netif.Card
	api     *engine.API
	run     *running
	applied []byte // последние настройки движка
	by      *bypass
	tried   time.Time
	// serverIPs помнит адреса серверов VPN, чтобы фильтр запрета не прыгал.
	serverIPs map[string][]string
	rejected  string // версия запрета, которая оказалась хуже
}

// live это то, что меняется само.
type live struct {
	Phase   string // off, starting, on, stopping
	Error   string
	VPN     VPNState
	Zapret  ZapretState
	Traffic engine.Traffic
}

// VPNState это связь через VPN.
type VPNState struct {
	On     bool   `json:"on"`
	OK     bool   `json:"ok"`
	Ms     int    `json:"ms"`
	Server string `json:"server"`
	Error  string `json:"error"`
}

// running это запущенный движок.
type running struct {
	alive func() bool
	stop  func() error
}

func random(n int) string { b := make([]byte, n); rand.Read(b); return hex.EncodeToString(b) }

// New читает настройки и запускает рабочий поток. Само ничего не включается.
func New(dir string) (*Core, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	c := &Core{Dir: dir, HTTP: &http.Client{Timeout: 5 * time.Minute}, wake: make(chan struct{}, 1), done: make(chan struct{})}
	c.v.Phase = "off"
	p := filepath.Join(dir, "app.log")
	if fi, err := os.Stat(p); err == nil && fi.Size() > 5<<20 {
		os.Rename(p, p+".old")
	}
	var err error
	if c.logf, err = os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err != nil {
		return nil, err
	}
	c.load()
	ctx, cancel := context.WithCancel(context.Background())
	c.quit = cancel
	go c.loop(ctx)
	return c, nil
}

// Close выключает всё и ждёт.
func (c *Core) Close() {
	c.quit()
	select {
	case <-c.done:
	case <-time.After(20 * time.Second):
	}
}

// Log пишет строку в журнал. Ключей и адресов подписок в нём быть не должно.
func (c *Core) Log(f string, a ...any) {
	s := fmt.Sprintf(f, a...)
	now := time.Now()
	c.logMu.Lock()
	defer c.logMu.Unlock()
	c.logs = append(c.logs, now.Format("15:04:05 ")+s)
	if len(c.logs) > 200 {
		c.logs = c.logs[len(c.logs)-200:]
	}
	fmt.Fprintln(c.logf, now.Format("2006-01-02 15:04:05"), s)
}

func (c *Core) kick() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// Power включает и выключает программу.
func (c *Core) Power(on bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if on && c.st.Mode != engine.ModeNone && len(c.sec.Profiles) == 0 {
		return errors.New("сначала добавь подключение или выбери «Ничего», тогда заработает один запрет")
	}
	c.want, c.v.Error = on, ""
	if on {
		c.v.Phase = "starting"
	} else if c.v.Phase != "off" {
		c.v.Phase = "stopping"
	}
	c.kick()
	return nil
}

func (c *Core) loop(ctx context.Context) {
	defer close(c.done)
	tick := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	var nextDelay time.Time
	for {
		select {
		case <-ctx.Done():
			c.stop(true)
			return
		case <-c.wake:
			nextDelay = time.Time{}
			c.tried = time.Time{}
		case <-tick.C:
		}
		c.mu.Lock()
		want, failed, off := c.want, c.v.Error != "", c.v.Phase == "off"
		c.mu.Unlock()
		if !want {
			if !off || c.by != nil {
				c.stop(false)
				c.set(func(v *live) { *v = live{Phase: "off", Error: v.Error} })
			}
			continue
		}
		if failed && time.Since(c.tried) < 30*time.Second {
			continue // не дёргаем компьютер каждые три секунды
		}
		c.tried = time.Now()
		if err := c.sync(ctx); err != nil {
			if ctx.Err() != nil {
				continue
			}
			c.Log("Не вышло: %v", err)
			c.stop(false)
			keep := !errors.Is(err, errDenied)
			c.mu.Lock()
			if c.want = c.want && keep; !c.want {
				c.v = live{Phase: "off"}
			}
			c.v.Error = err.Error()
			c.mu.Unlock()
			continue
		}
		c.set(func(v *live) { v.Phase, v.Error = "on", "" })
		if c.run == nil {
			continue
		}
		if t, err := c.api.Traffic(ctx); err == nil {
			c.set(func(v *live) { v.Traffic = t })
		}
		if time.Now().After(nextDelay) {
			nextDelay = time.Now().Add(30 * time.Second)
			c.checkVPN(ctx)
		}
	}
}

func (c *Core) set(f func(*live)) { c.mu.Lock(); f(&c.v); c.mu.Unlock() }

// errDenied: человек отказал в правах, сами не повторяем.
var errDenied = errors.New("без разрешения администратора программа не работает")

// sync приводит всё к нужному состоянию. Зовётся каждые три секунды и сразу
// после любой перемены. Если всё уже так, ничего не делает.
func (c *Core) sync(ctx context.Context) error {
	c.mu.Lock()
	st := c.st
	prof, pick := c.profileLocked()
	c.mu.Unlock()

	card, err := netif.Find()
	if err != nil {
		return err
	}
	if len(card.DNS) == 0 {
		return errors.New("у этой сети не указан DNS")
	}
	moved := !c.card.Same(card)
	if moved && c.card.Index != 0 {
		c.Log("Сеть сменилась: %s", card.Name)
	}
	c.card = card

	need := st.Mode != engine.ModeNone || relayed
	if c.run != nil && !c.run.alive() {
		c.Log("Движок VPN закрылся сам, включаю снова")
		c.run.stop()
		c.run, c.applied = nil, nil
	}
	if c.run == nil {
		if v := foreign(); v != "" {
			return fmt.Errorf("уже включён другой VPN: %s. Выключи его и включи снова", v)
		}
	}
	servers := c.servers(ctx, prof, pick, st.Mode)
	if need {
		if err := c.startEngine(ctx); err != nil {
			return err
		}
		relay, err := c.relay()
		if err != nil {
			return err
		}
		pl := engine.Plan{Mode: st.Mode, Nodes: prof.Nodes, Pick: pick, Sites: st.Sites, DNS: card.DNS, Device: tunName,
			Relay: relay, Blocked: engine.Blocked, Secret: c.api.Secret, Control: c.api.Addr, Tun: true}
		if exe, err := os.Executable(); err == nil {
			pl.Self = filepath.Base(exe)
		}
		for _, a := range st.Apps {
			pl.Apps = append(pl.Apps, appOf(a))
		}
		if st.Mode == engine.ModeNone {
			pl.Nodes = nil
		}
		cfg, err := engine.Config(pl)
		if err != nil {
			return err
		}
		if string(cfg) != string(c.applied) {
			if err := c.api.Apply(ctx, cfg); err != nil {
				return err
			}
			if up, err := c.api.TunUp(ctx); err != nil || !up {
				return errors.New("туннель VPN не включился. Посмотри журнал engine.log")
			}
			if c.applied == nil {
				c.Log("Туннель включён, сеть %s", card.Name)
			}
			c.applied = cfg
		}
	} else if c.run != nil {
		c.stopEngine(false)
	}
	c.set(func(v *live) {
		v.VPN.On = st.Mode != engine.ModeNone
		if !v.VPN.On {
			v.VPN = VPNState{}
		}
	})

	c.mu.Lock()
	again := c.reset
	c.reset = false
	c.mu.Unlock()
	if again && c.by != nil {
		c.by.stop()
		c.by = nil
		c.mu.Lock()
		c.st.Pilot.Current, c.st.Pilot.Ranked = "", nil
		c.saveLocked()
		c.mu.Unlock()
	}

	// Запрет нужен везде, где не всё идёт через VPN.
	key := bypassKey{Card: card.Index, Servers: strings.Join(servers, " "), Engine: c.run != nil}
	if c.by != nil && (st.Mode == engine.ModeAll || c.by.key != key) {
		c.by.stop()
		c.by = nil
	}
	if st.Mode == engine.ModeAll {
		c.set(func(v *live) { v.Zapret = ZapretState{Text: "Не нужен: всё идёт через VPN"} })
	} else if c.by == nil {
		c.by = c.startBypass(key, servers)
	}
	return nil
}

// servers это адреса сервера VPN: запрет их не трогает.
func (c *Core) servers(ctx context.Context, p Profile, pick int, m engine.Mode) (out []string) {
	if m == engine.ModeNone {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	nodes := p.Nodes
	if pick >= 0 {
		nodes = nodes[pick : pick+1]
	}
	const most = 40 // фильтр WinDivert не бесконечный
	seen := map[string]bool{}
	for _, n := range nodes {
		ips := []string{n.Server()}
		if _, err := netip.ParseAddr(n.Server()); err != nil {
			if ips = c.serverIPs[n.Server()]; ips == nil {
				ips, _ = c.resolve(ctx, n.Server())
				if len(ips) > 0 {
					if c.serverIPs == nil {
						c.serverIPs = map[string][]string{}
					}
					c.serverIPs[n.Server()] = ips
				}
			}
		}
		for _, ip := range ips {
			if !seen[ip] && len(out) < most {
				seen[ip] = true
				out = append(out, ip)
			}
		}
	}
	return
}

// resolve ищет настоящий адрес сайта: пока включён туннель, через движок,
// потому что система в это время получает выдуманные адреса.
func (c *Core) resolve(ctx context.Context, host string) ([]string, error) {
	var ss []string
	var err error
	if api := c.live(); api != nil {
		ss, err = api.Resolve(ctx, host)
	} else {
		var as []netip.Addr
		as, err = net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
		for _, a := range as {
			ss = append(ss, a.Unmap().String())
		}
	}
	for _, s := range ss {
		if a, e := netip.ParseAddr(s); e == nil && (a.IsPrivate() || a.IsLoopback() || a.IsUnspecified()) {
			return nil, errors.New("DNS отдаёт ложный адрес, включи безопасный DNS")
		}
	}
	return ss, err
}

// live отдаёт управление движком, если туннель включён. Зовётся из разных потоков.
func (c *Core) live() *engine.API {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.liveAPI
}

func (c *Core) startEngine(ctx context.Context) error {
	if c.run != nil {
		return nil
	}
	dir := filepath.Join(c.Dir, "vpn")
	hc := *c.HTTP
	exe, sum, err := engine.Ensure(ctx, &hc, dir)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	addr := l.Addr().String()
	l.Close()
	api := engine.NewAPI(addr, random(24))
	r, err := launch(ctx, c.Dir, exe, sum, engine.Idle(api.Addr, api.Secret))
	if err != nil {
		return err
	}
	if err := api.Wait(ctx, 20*time.Second); err != nil {
		r.stop()
		return fmt.Errorf("движок VPN не запустился: %w", err)
	}
	c.api, c.run, c.applied = api, r, nil
	c.mu.Lock()
	c.liveAPI = api
	c.mu.Unlock()
	return nil
}

// stopEngine выключает туннель. На Маке сам движок остаётся ждать, чтобы не
// спрашивать пароль при каждом включении; all закрывает и его.
func (c *Core) stopEngine(all bool) {
	if c.run == nil {
		return
	}
	if keepEngine && !all && c.run.alive() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if c.applied == nil || c.api.Apply(ctx, engine.Idle(c.api.Addr, c.api.Secret)) == nil {
			c.applied = nil
			c.setLive(nil)
			return
		}
	}
	if err := c.run.stop(); err != nil {
		c.Log("Движок VPN не закрылся: %v", err)
	}
	c.run, c.applied = nil, nil
	c.setLive(nil)
}

func (c *Core) setLive(a *engine.API) { c.mu.Lock(); c.liveAPI = a; c.mu.Unlock() }

func (c *Core) stop(all bool) {
	if c.by != nil {
		c.by.stop()
		c.by = nil
	}
	c.stopEngine(all)
	if all {
		c.closeRelay()
	}
	c.card = netif.Card{}
}

// checkVPN проверяет интернет через VPN, чтобы окно не врало «подключено».
func (c *Core) checkVPN(ctx context.Context) {
	c.mu.Lock()
	on := c.v.VPN.On
	prof, pick := c.profileLocked()
	c.mu.Unlock()
	if !on {
		return
	}
	ms, err := c.api.Delay(ctx, engine.Group)
	if pick < 0 { // спрашиваем, какой сервер оказался самым быстрым
		now := c.api.Now(ctx, engine.Auto)
		for i := range prof.Nodes {
			if engine.NodeName(i) == now {
				pick = i
			}
		}
	}
	s := VPNState{On: true, OK: err == nil, Ms: ms}
	if pick >= 0 && pick < len(prof.Nodes) {
		s.Server = prof.Nodes[pick].Name
	}
	if err != nil {
		s.Error = "Сервер VPN не отвечает. Выбранные приложения сейчас без интернета"
	}
	c.mu.Lock()
	old := c.v.VPN
	if c.v.VPN.On {
		c.v.VPN = s
	}
	c.mu.Unlock()
	if old.OK != s.OK || old.Error != s.Error {
		if s.OK {
			c.Log("VPN работает, ответ за %d мс", s.Ms)
		} else {
			c.Log("%s", s.Error)
		}
	}
}
