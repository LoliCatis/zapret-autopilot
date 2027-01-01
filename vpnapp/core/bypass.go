package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"zapret-autopilot/flowseal"
	"zapret-autopilot/pilot"
	"zapret-autopilot/probe"
)

// ZapretState это запрет на экране.
type ZapretState struct {
	On     bool   `json:"on"`     // обход включён
	Text   string `json:"text"`   // что происходит
	Method string `json:"method"` // включённый метод
	N      int    `json:"n"`      // перебор: номер и сколько всего
	Of     int    `json:"of"`
}

// bypassKey: при любой перемене запрет надо перезапустить.
type bypassKey struct {
	Card    int
	Servers string
	Engine  bool
}

// tools это запрет на этой системе.
type tools struct {
	list  []flowseal.Strategy
	eng   pilot.Engine
	world pilot.World
	p     *probe.Prober
	every func(ctx context.Context, p *pilot.Pilot) // обновление методов
	close func()
}

type bypass struct {
	key    bypassKey
	cancel context.CancelFunc
	done   chan struct{}
}

func (b *bypass) stop() { b.cancel(); <-b.done }

func (c *Core) startBypass(key bypassKey, servers []string) *bypass {
	ctx, cancel := context.WithCancel(context.Background())
	b := &bypass{key: key, cancel: cancel, done: make(chan struct{})}
	card := c.card
	go func() {
		defer close(b.done)
		defer c.set(func(v *live) { v.Zapret = ZapretState{} })
		for ctx.Err() == nil {
			c.zapret(func(z *ZapretState) { *z = ZapretState{Text: "Готовлю запрет"} })
			t, err := c.tools(ctx, card, servers)
			if err == nil {
				err = c.hold(ctx, t)
				t.close()
			}
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				c.Log("Запрет: %v", err)
				text := "Не работает: " + err.Error()
				if errors.Is(err, errFree) {
					text = "Не нужен: сайты открываются сами"
				}
				c.zapret(func(z *ZapretState) { *z = ZapretState{Text: text} })
			}
			select {
			case <-ctx.Done():
			case <-time.After(wait(err)):
			}
		}
	}()
	return b
}

// errFree: сайты открываются и без обхода.
var errFree = errors.New("сайты открываются сами, запрет пока не нужен")

func wait(err error) time.Duration {
	if errors.Is(err, errFree) || errors.Is(err, pilot.ErrNone) {
		return 10 * time.Minute
	}
	return time.Minute
}

func (c *Core) zapret(f func(*ZapretState)) { c.set(func(v *live) { f(&v.Zapret) }) }

// world добавляет к настоящему миру показ состояния в окне.
type world struct {
	pilot.World
	c *Core
}

func (w world) Log(f string, a ...any) {
	s := fmt.Sprintf(f, a...)
	w.c.Log("Запрет: %s", s)
	w.c.zapret(func(z *ZapretState) { z.Text, z.N, z.Of = s, 0, 0 })
}

// eng сообщает окну, включён ли обход и каким методом.
type eng struct {
	pilot.Engine
	c *Core
}

func (e eng) StartMain(s flowseal.Strategy) error {
	err := e.Engine.StartMain(s)
	if err == nil {
		e.c.zapret(func(z *ZapretState) { z.On, z.Method = true, s.Name })
	}
	return err
}

func (e eng) StopMain() error {
	e.c.zapret(func(z *ZapretState) { z.On, z.Method = false, "" })
	return e.Engine.StopMain()
}

// hold выбирает лучший метод и держит связь, пока не отменят.
func (c *Core) hold(ctx context.Context, t tools) error {
	c.mu.Lock()
	mem := c.st.Pilot
	c.mu.Unlock()
	w := world{t.world, c}
	p := &pilot.Pilot{W: w, E: eng{t.eng, c}, P: t.p, R: pilot.DefaultRules(), M: &mem, S: t.list}
	p.Save = func() { c.mu.Lock(); c.st.Pilot = mem; c.saveLocked(); c.mu.Unlock() }
	p.Show = func(e pilot.Event) {
		if s := e.Line(); s != "" {
			c.Log("%s", s)
		}
		c.zapret(func(z *ZapretState) {
			switch e.Stage {
			case pilot.Testing:
				z.Text, z.N, z.Of = "Проверяю метод «"+e.Name+"»", e.N, e.Of
			case pilot.Final:
				z.Text, z.N, z.Of = "Сравниваю лучшие: «"+e.Name+"»", e.N, e.Of
			}
		})
	}
	if t.every != nil {
		p.Every = func(x context.Context) { t.every(x, p) }
	}
	defer p.E.StopMain()
	if !known(t.list, mem.Current) || len(mem.Ranked) == 0 {
		if err := c.first(ctx, p, t); err != nil {
			return err
		}
	}
	return p.Run(ctx)
}

func known(l []flowseal.Strategy, name string) bool {
	for _, s := range l {
		if s.Name == name {
			return true
		}
	}
	return false
}

// first это самый первый перебор.
func (c *Core) first(ctx context.Context, p *pilot.Pilot, t tools) error {
	for said := (pilot.Guard{}); ; {
		g := p.W.Guard()
		if g == (pilot.Guard{}) {
			break
		}
		if g != said {
			said = g
			p.W.Log("Жду, когда закроешь: %s", g.Faceit+g.Game+g.VPN)
		}
		if err := p.W.Sleep(ctx, 3*time.Second); err != nil {
			return err
		}
	}
	wctx, cancel := p.W.Watch(ctx)
	defer cancel()
	p.W.Log("Смотрю, что открывается без запрета")
	if !t.p.Online(wctx) {
		return errors.New("российские сайты не открываются, похоже, нет интернета")
	}
	base := t.p.Full(wctx, true, false)
	if wctx.Err() != nil {
		return errors.New("проверку прервали, повторю")
	}
	p.M.Base = base
	blocked := false
	for _, n := range base.Failed(nil) {
		c.Log("Без запрета не открылось: %s (%s)", n, base[n].Detail)
		// Сайт ответил сам, но отказал: связь не закрыта, обход тут не поможет.
		blocked = blocked || !strings.HasPrefix(base[n].Detail, "ответ ")
	}
	if !blocked {
		return errFree
	}
	err := p.FullRank(wctx)
	if err != nil && !errors.Is(err, pilot.ErrNone) {
		return err
	}
	// Ни один метод не открыл всё: берём тот, что открыл хоть что-то.
	if len(p.M.Ranked) == 0 || err != nil && len(p.M.Ranked[0].Failed) >= len(base.Failed(nil)) {
		p.M.Ranked, p.M.Current = nil, ""
		p.Save()
		return pilot.ErrNone
	}
	p.M.Current = p.M.Ranked[0].Name
	p.Save()
	return nil
}

// Rerank забывает прежний выбор и перебирает методы заново.
func (c *Core) Rerank() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.want || c.st.Mode == "all" {
		return errors.New("сначала включи программу в режиме, где работает запрет")
	}
	c.reset = true
	c.kick()
	return nil
}
