//go:build !windows

package core

import (
	"context"
	"net"
	"sync"
	"time"

	"zapret-autopilot/pilot"
	"zapret-autopilot/probe"

	"zapretvpn/engine"
	"zapretvpn/netif"
	"zapretvpn/split"
)

// На Маке запрет встроенный: движок отдаёт ему YouTube и Discord.
const relayed = true

type relay struct {
	s    *split.Server
	conf engine.Relay
	mu   sync.Mutex
	card netif.Card
}

var theRelay *relay

func (r *relay) dial(ctx context.Context, addr string) (*net.TCPConn, error) {
	r.mu.Lock()
	c := r.card
	r.mu.Unlock()
	return c.Dial(ctx, addr)
}

func (c *Core) relay() (*engine.Relay, error) {
	if theRelay == nil {
		r := &relay{conf: engine.Relay{User: random(8), Pass: random(16)}}
		r.s = &split.Server{User: r.conf.User, Pass: r.conf.Pass, Dial: r.dial, Resolve: c.resolve}
		p, err := r.s.Open()
		if err != nil {
			return nil, err
		}
		r.conf.Port = p
		theRelay = r
	}
	theRelay.mu.Lock()
	theRelay.card = c.card
	theRelay.mu.Unlock()
	return &theRelay.conf, nil
}

func (c *Core) closeRelay() {
	if theRelay != nil {
		theRelay.s.Close()
		theRelay = nil
	}
}

// calm это мир без игр и античита: встроенный запрет их не касается.
type calm struct{}

func (calm) Now() time.Time         { return time.Now() }
func (calm) Guard() pilot.Guard     { return pilot.Guard{} }
func (calm) Log(f string, a ...any) {}
func (calm) Watch(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithCancel(ctx)
}
func (calm) Sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

func (c *Core) tools(_ context.Context, card netif.Card, _ []string) (tools, error) {
	e := &split.Engine{S: theRelay.s, Dial: theRelay.dial}
	return tools{list: split.Methods(), eng: e, world: calm{},
		p: &probe.Prober{Resolve: c.resolve, Control: card.Control, Via: e.Via}, close: func() {}}, nil
}
