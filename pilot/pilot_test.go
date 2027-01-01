package pilot

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"zapret-autopilot/flowseal"
	"zapret-autopilot/probe"
)

// sim это выдуманный мир: часы идут только когда программа спит или проверяет.
type sim struct {
	t       *testing.T
	now     time.Time
	guard   func(time.Time) Guard
	works   func(strategy string, lane bool, now time.Time) bool
	online  func(time.Time) bool
	main    string
	lane    string
	dir     string
	starts  int
	probes  int
	unloads int
	crash   bool
	log     []string
	// нарушения правил
	touched []string
}

type simCtx struct {
	context.Context
	s *sim
}

func (c simCtx) Err() error {
	if e := c.Context.Err(); e != nil {
		return e
	}
	if c.s.guard(c.s.now).busy() != "" {
		return context.Canceled
	}
	return nil
}

func (s *sim) Now() time.Time { return s.now }
func (s *sim) Sleep(ctx context.Context, d time.Duration) error {
	for d > 0 && ctx.Err() == nil {
		st := min(d, time.Second)
		s.now, d = s.now.Add(st), d-st
	}
	return ctx.Err()
}
func (s *sim) Guard() Guard { return s.guard(s.now) }
func (s *sim) Watch(ctx context.Context) (context.Context, context.CancelFunc) {
	return simCtx{ctx, s}, func() {}
}
func (s *sim) Log(f string, a ...any) {
	s.log = append(s.log, s.now.Format("15:04:05 ")+fmt.Sprintf(f, a...))
}

func (s *sim) check(what string) {
	if b := s.guard(s.now).busy(); b != "" {
		s.touched = append(s.touched, what+": "+b)
	}
}
func (s *sim) StartMain(x flowseal.Strategy) error {
	s.check("включение")
	if s.main != "" {
		s.t.Error("две основные копии сразу")
	}
	s.starts++
	if s.crash {
		return errors.New("упала")
	}
	s.main, s.dir = x.Name, x.Dir
	return nil
}
func (s *sim) StopMain() error { s.main = ""; return nil }
func (s *sim) MainAlive() bool { return s.main != "" }
func (s *sim) StartProbe(x flowseal.Strategy) error {
	s.check("проба")
	if s.lane != "" {
		s.t.Error("две пробные копии сразу")
	}
	s.probes++
	s.lane = x.Name
	return nil
}
func (s *sim) StopProbe() error    { s.lane = ""; return nil }
func (s *sim) UnloadDriver() error { s.unloads++; return nil }

func (s *sim) ok(lane bool) bool {
	n := s.main
	if lane {
		n = s.lane
	}
	return s.online(s.now) && s.works(n, lane, s.now)
}
func (s *sim) One(ctx context.Context, name string, lane bool) probe.Check {
	s.Sleep(ctx, time.Second)
	return probe.Check{OK: s.ok(lane), Ms: 100}
}
func (s *sim) Full(ctx context.Context, lane, speed bool) probe.Report {
	s.Sleep(ctx, 5*time.Second)
	r := probe.Report{}
	for _, n := range probe.Required {
		r[n] = probe.Check{OK: s.ok(lane), Ms: 100}
	}
	return r
}
func (s *sim) Online(context.Context) bool { return s.online(s.now) }

func strategies(names ...string) (out []flowseal.Strategy) {
	for _, n := range names {
		out = append(out, flowseal.Strategy{Name: n, Dir: "old"})
	}
	return
}

func world(t *testing.T) (*sim, *Pilot) {
	s := &sim{t: t, now: time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC),
		guard:  func(time.Time) Guard { return Guard{} },
		online: func(time.Time) bool { return true },
		works:  func(n string, _ bool, _ time.Time) bool { return n != "" && n != "плохая" }}
	p := &Pilot{W: s, E: s, P: s, R: DefaultRules(), S: strategies("A", "B", "C", "плохая"), Save: func() {},
		M: &Memory{Current: "A", Ranked: []Score{{Name: "A"}, {Name: "B"}, {Name: "C"}}, LastFull: s.now}}
	return s, p
}

func (s *sim) run(p *Pilot, d time.Duration) {
	s.t.Helper()
	end := s.now.Add(d)
	for s.now.Before(end) {
		if err := p.Step(context.Background()); err != nil {
			s.t.Fatalf("%v\n%s", err, strings.Join(s.log, "\n"))
		}
		s.Sleep(context.Background(), p.R.Tick)
	}
	if len(s.touched) > 0 {
		s.t.Errorf("трогала связь, когда нельзя: %v", s.touched)
	}
	if s.t.Failed() {
		s.t.Log(strings.Join(s.log, "\n"))
	}
}

func TestQuietWhenHealthy(t *testing.T) {
	s, p := world(t)
	s.run(p, 3*time.Hour)
	if s.starts != 1 || s.probes != 0 || s.main != "A" {
		t.Errorf("включений %d, проб %d, работает %s", s.starts, s.probes, s.main)
	}
}

func TestSwitchOnBlock(t *testing.T) {
	s, p := world(t)
	dead := s.now.Add(10 * time.Minute)
	s.works = func(n string, _ bool, now time.Time) bool { return n == "B" || (n == "A" && now.Before(dead)) }
	s.run(p, 20*time.Minute)
	if s.main != "B" || p.M.LastGood != "B" || s.starts != 2 {
		t.Errorf("работает %s, включений %d", s.main, s.starts)
	}
}

func TestOneMissIsNotAnOutage(t *testing.T) {
	s, p := world(t)
	from := s.now.Add(10 * time.Minute)
	s.works = func(n string, _ bool, now time.Time) bool {
		return now.Before(from) || now.After(from.Add(65*time.Second)) || now.Second()%20 > 3
	}
	s.run(p, 30*time.Minute)
	if s.starts != 1 {
		t.Errorf("дёрнулась из-за осечки, включений %d", s.starts)
	}
}

func TestInternetDown(t *testing.T) {
	s, p := world(t)
	a, b := s.now.Add(10*time.Minute), s.now.Add(70*time.Minute)
	s.online = func(n time.Time) bool { return n.Before(a) || n.After(b) }
	s.run(p, 2*time.Hour)
	if s.starts != 1 || s.probes != 0 {
		t.Errorf("включений %d, проб %d", s.starts, s.probes)
	}
}

// В пробе запасная работает, а на деле нет: каждый раз возврат и лимит смен.
func TestNoFlapping(t *testing.T) {
	s, p := world(t)
	s.works = func(n string, lane bool, _ time.Time) bool { return lane }
	s.run(p, 6*time.Hour)
	if p.M.Current != "A" {
		t.Errorf("не вернулась на A: %s", p.M.Current)
	}
	if len(p.M.Switches) > 3 || s.starts > 1+2*3*6 {
		t.Errorf("смен за час %d, включений за 6 часов %d", len(p.M.Switches), s.starts)
	}
}

func TestEverythingDead(t *testing.T) {
	s, p := world(t)
	s.works = func(string, bool, time.Time) bool { return false }
	s.run(p, 12*time.Hour)
	// паузы растут до двух часов: около 10 подходов по 2 запасных и 2 перебора
	if s.starts != 1 || s.probes > 40 {
		t.Errorf("включений %d, проб %d", s.starts, s.probes)
	}
}

func TestGameAndVPNFreeze(t *testing.T) {
	for _, g := range []Guard{{Game: "cs2.exe"}, {VPN: "AmneziaVPN"}} {
		s, p := world(t)
		a, b := s.now.Add(10*time.Minute), s.now.Add(2*time.Hour)
		s.guard = func(n time.Time) Guard {
			if n.After(a) && n.Before(b) {
				return g
			}
			return Guard{}
		}
		s.works = func(n string, _ bool, now time.Time) bool { return n == "B" || now.Before(a) }
		s.run(p, 119*time.Minute)
		if s.main != "A" || s.starts != 1 || s.probes != 0 {
			t.Errorf("%v: тронула, работает %s", g, s.main)
		}
		s.run(p, 15*time.Minute)
		if s.main != "B" {
			t.Errorf("%v: после паузы не сменила, работает %s", g, s.main)
		}
	}
}

// Игра открывается в самый разгар перебора, на каждой секунде по очереди.
func TestGameOpensMidway(t *testing.T) {
	for sec := 1; sec < 240; sec += 7 {
		s, p := world(t)
		dead := s.now.Add(time.Minute)
		open := dead.Add(time.Duration(sec) * time.Second)
		s.works = func(n string, _ bool, now time.Time) bool { return n == "C" || now.Before(dead) }
		s.guard = func(n time.Time) Guard {
			if n.Before(open) {
				return Guard{}
			}
			return Guard{Game: "cs2.exe"}
		}
		s.run(p, 20*time.Minute)
		if s.lane != "" || s.main == "" {
			t.Fatalf("%d с: проба %q, основная %q", sec, s.lane, s.main)
		}
	}
}

func TestFaceitStopsAndReturns(t *testing.T) {
	s, p := world(t)
	a, b := s.now.Add(10*time.Minute), s.now.Add(time.Hour)
	s.guard = func(n time.Time) Guard {
		if n.After(a) && n.Before(b) {
			return Guard{Faceit: "faceitclient.exe", Game: "cs2.exe"}
		}
		return Guard{}
	}
	s.run(p, 11*time.Minute)
	if s.main != "" || s.unloads != 1 {
		t.Errorf("на FACEIT работает %q, выгрузок %d", s.main, s.unloads)
	}
	s.run(p, time.Hour)
	if s.main != "A" {
		t.Errorf("после FACEIT не вернулась: %q", s.main)
	}
}

func TestCrashLoopStops(t *testing.T) {
	s, p := world(t)
	s.crash = true
	var err error
	for i := 0; i < 50 && err == nil; i++ {
		err = p.Step(context.Background())
	}
	if err == nil || s.starts > 4 {
		t.Errorf("не остановилась: %v, включений %d", err, s.starts)
	}
	s, p = world(t)
	s.run(p, time.Minute)
	s.main = "" // убили снаружи
	s.run(p, time.Minute)
	if s.main != "A" || s.starts != 2 {
		t.Errorf("не подняла после падения: %q", s.main)
	}
}

func TestRank(t *testing.T) {
	s, p := world(t)
	s.works = func(n string, _ bool, now time.Time) bool {
		return n == "B" || (n == "C" && now.Second()%3 != 0)
	}
	if err := p.FullRank(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p.M.Ranked[0].Name != "B" || p.M.Ranked[0].Passed != p.R.Tries {
		t.Errorf("%+v", p.M.Ranked)
	}
	s.works = func(string, bool, time.Time) bool { return false }
	if err := p.FullRank(context.Background()); !errors.Is(err, ErrNone) {
		t.Errorf("ждала ErrNone: %v", err)
	}
}

func TestBetter(t *testing.T) {
	a := Score{Passed: 5, Quic: 5, KBps: 1000, Ms: 900}
	for _, b := range []Score{{Passed: 4, Quic: 5, KBps: 9000, Ms: 1}, {Passed: 5, Quic: 0, KBps: 9000}, {Passed: 5, Quic: 5, KBps: 700, Ms: 1}, {Passed: 5, Quic: 5, KBps: 950, Ms: 1000}} {
		if !better(a, b) || better(b, a) {
			t.Errorf("%+v", b)
		}
	}
}

func fresh() []flowseal.Strategy {
	f := strategies("A", "B", "новая")
	for i := range f {
		f[i].Dir = "new"
	}
	return f
}

func TestUpdate(t *testing.T) {
	s, p := world(t)
	s.run(p, time.Minute)
	ok, err := p.TryUpdate(context.Background(), fresh())
	if !ok || err != nil || s.dir != "new" || p.S[0].Dir != "new" {
		t.Errorf("не обновилась: %v %v %s", ok, err, s.dir)
	}
}

func TestUpdateWorseKeepsOld(t *testing.T) {
	// в пробе новая версия не открывает ничего
	s, p := world(t)
	s.run(p, time.Minute)
	s.works = func(_ string, lane bool, _ time.Time) bool { return !lane }
	if ok, err := p.TryUpdate(context.Background(), fresh()); ok || err != nil || s.dir != "old" || s.starts != 1 {
		t.Errorf("%v %v %s", ok, err, s.dir)
	}
	// в пробе открывает, а на деле нет
	s, p = world(t)
	s.run(p, time.Minute)
	s.works = func(_ string, lane bool, _ time.Time) bool { return lane || s.dir == "old" }
	if ok, err := p.TryUpdate(context.Background(), fresh()); ok || err != nil || s.dir != "old" || p.S[0].Dir != "old" {
		t.Errorf("не вернулась на старую: %v %v %s", ok, err, s.dir)
	}
}
