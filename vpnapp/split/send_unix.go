//go:build !windows

package split

import (
	"net"

	"golang.org/x/sys/unix"
)

func onFD(c *net.TCPConn, f func(fd int) error) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var in error
	if err := rc.Control(func(fd uintptr) { in = f(int(fd)) }); err != nil {
		return err
	}
	return in
}

// sendLost отправляет кусок, который умрёт на первом же узле сети. Система
// потом сама пришлёт его повторно, уже после следующих кусков.
func sendLost(c *net.TCPConn, p []byte) error {
	level, opt := unix.IPPROTO_IP, unix.IP_TTL
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok && a.IP.To4() == nil {
		level, opt = unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	}
	old := 64
	err := onFD(c, func(fd int) (e error) {
		if v, e := unix.GetsockoptInt(fd, level, opt); e == nil && v > 0 {
			old = v
		}
		return unix.SetsockoptInt(fd, level, opt, 1)
	})
	if err != nil { // не вышло спрятать, отправляем обычно
		_, err = c.Write(p)
		return err
	}
	_, err = c.Write(p)
	if e := onFD(c, func(fd int) error { return unix.SetsockoptInt(fd, level, opt, old) }); err == nil {
		err = e
	}
	return err
}

// sendOOB отправляет кусок и один срочный байт, который сервер пропустит.
func sendOOB(c *net.TCPConn, p []byte) error {
	b := append(append([]byte{}, p...), 'a') // срочным считается последний байт
	sent := 0
	err := onFD(c, func(fd int) (e error) {
		sent, e = unix.SendmsgN(fd, b, nil, nil, unix.MSG_OOB)
		return e
	})
	if err != nil {
		return err
	}
	if sent < len(b) {
		return net.ErrWriteToConnected
	}
	return nil
}
