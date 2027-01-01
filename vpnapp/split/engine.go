package split

import (
	"context"
	"net"
	"sync"

	"zapret-autopilot/flowseal"
)

// Engine даёт перебору из 0.2 управлять встроенным обходом так же, как winws2.
type Engine struct {
	S    *Server
	Dial Dialer

	mu    sync.Mutex
	probe *Method
}

func (e *Engine) StartMain(s flowseal.Strategy) error {
	m, err := Parse(s.Args)
	if err == nil {
		e.S.Set(&m)
	}
	return err
}
func (e *Engine) StopMain() error     { e.S.Set(nil); return nil }
func (e *Engine) MainAlive() bool     { return e.S.Active() }
func (e *Engine) UnloadDriver() error { return nil }

func (e *Engine) StartProbe(s flowseal.Strategy) error {
	m, err := Parse(s.Args)
	if err == nil {
		e.mu.Lock()
		e.probe = &m
		e.mu.Unlock()
	}
	return err
}
func (e *Engine) StopProbe() error { e.mu.Lock(); e.probe = nil; e.mu.Unlock(); return nil }

// Via соединяет для проверки: с рабочим способом или с пробным.
func (e *Engine) Via(ctx context.Context, addr string, lane bool) (net.Conn, error) {
	c, err := e.Dial(ctx, addr)
	if err != nil {
		return nil, err
	}
	m := e.S.method()
	if lane {
		e.mu.Lock()
		m = Method{}
		if e.probe != nil {
			m = *e.probe
		}
		e.mu.Unlock()
	}
	return NewConn(c, m), nil
}
