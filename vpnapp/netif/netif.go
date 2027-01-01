// Package netif находит настоящую сетевую карту: через неё ходят запрет и
// проверки, чтобы не попасть в собственный VPN.
package netif

import (
	"context"
	"errors"
	"net"
	"syscall"
)

// Card это карта, через которую компьютер выходит в интернет.
type Card struct {
	Index int
	Name  string
	DNS   []string
}

// ErrNone: сети нет.
var ErrNone = errors.New("не нашла подключения к интернету")

// Same: сеть та же самая.
func (c Card) Same(o Card) bool {
	if c.Index != o.Index || len(c.DNS) != len(o.DNS) {
		return false
	}
	for i := range c.DNS {
		if c.DNS[i] != o.DNS[i] {
			return false
		}
	}
	return true
}

// Control привязывает соединение к этой карте.
func (c Card) Control(network, _ string, rc syscall.RawConn) error {
	var in error
	if err := rc.Control(func(fd uintptr) { in = bind(fd, network, c.Index) }); err != nil {
		return err
	}
	return in
}

// Dial соединяется мимо VPN.
func (c Card) Dial(ctx context.Context, addr string) (*net.TCPConn, error) {
	x, err := (&net.Dialer{Control: c.Control}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return x.(*net.TCPConn), nil
}
