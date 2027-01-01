package netif

import (
	"net"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// Find для Linux нужен только проверкам при разработке.
func Find() (Card, error) {
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return Card{}, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 2 && f[1] == "00000000" && f[0] != "Meta" {
			ifc, err := net.InterfaceByName(f[0])
			if err != nil {
				return Card{}, err
			}
			c := Card{Index: ifc.Index, Name: ifc.Name}
			r, _ := os.ReadFile("/etc/resolv.conf")
			for _, l := range strings.Split(string(r), "\n") {
				if f := strings.Fields(l); len(f) == 2 && f[0] == "nameserver" {
					c.DNS = append(c.DNS, f[1])
				}
			}
			return c, nil
		}
	}
	return Card{}, ErrNone
}

func bind(fd uintptr, _ string, idx int) error {
	ifc, err := net.InterfaceByIndex(idx)
	if err != nil {
		return err
	}
	return unix.BindToDevice(int(fd), ifc.Name)
}
