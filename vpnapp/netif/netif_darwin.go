package netif

import (
	"net"
	"net/netip"
	"os/exec"
	"strings"

	"golang.org/x/sys/unix"
)

// Find спрашивает у системы главную сеть. Туннели (utun, ipsec, ppp) не годятся.
func Find() (Card, error) {
	// Порядок служб в настройках сети: первая работающая и есть главная.
	out, err := exec.Command("/usr/sbin/networksetup", "-listnetworkserviceorder").Output()
	if err != nil {
		return Card{}, err
	}
	for _, dev := range devices(string(out)) {
		ifc, err := net.InterfaceByName(dev)
		if err != nil || ifc.Flags&net.FlagUp == 0 {
			continue
		}
		if r, err := exec.Command("/usr/sbin/ipconfig", "getoption", dev, "router").Output(); err != nil || strings.TrimSpace(string(r)) == "" {
			// Адрес могли прописать руками: смотрим, есть ли он вообще.
			if !hasIPv4(ifc) {
				continue
			}
		}
		return Card{Index: ifc.Index, Name: dev, DNS: dns(dev)}, nil
	}
	return Card{}, ErrNone
}

func devices(s string) (out []string) {
	for _, l := range strings.Split(s, "\n") {
		if _, r, ok := strings.Cut(l, "Device: "); ok {
			d := strings.TrimSuffix(strings.TrimSpace(r), ")")
			if d != "" && !strings.HasPrefix(d, "utun") && !strings.HasPrefix(d, "ipsec") && !strings.HasPrefix(d, "ppp") {
				out = append(out, d)
			}
		}
	}
	return
}

func hasIPv4(ifc *net.Interface) bool {
	as, _ := ifc.Addrs()
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLinkLocalUnicast() {
			return true
		}
	}
	return false
}

func dns(dev string) []string {
	// scutil видит и то, что прописано руками, и то, что выдал роутер.
	out, _ := exec.Command("/usr/sbin/scutil", "--dns").Output()
	if d := scoped(string(out), dev); len(d) > 0 {
		return d
	}
	b, _ := exec.Command("/usr/sbin/ipconfig", "getoption", dev, "domain_name_server").Output()
	return addrs(strings.Fields(string(b)))
}

// scoped достаёт DNS карты dev из раздела «scoped queries».
func scoped(s, dev string) []string {
	_, s, _ = strings.Cut(s, "DNS configuration (for scoped queries)")
	for _, block := range strings.Split(s, "resolver #") {
		if !strings.Contains(block, "("+dev+")") {
			continue
		}
		var ds []string
		for _, l := range strings.Split(block, "\n") {
			if strings.Contains(l, "nameserver[") {
				_, v, _ := strings.Cut(l, " : ")
				ds = append(ds, strings.TrimSpace(v))
			}
		}
		return addrs(ds)
	}
	return nil
}

func addrs(ss []string) (out []string) {
	for _, s := range ss {
		ip, err := netip.ParseAddr(s)
		if err != nil || ip.IsLinkLocalUnicast() {
			continue
		}
		if s = ip.String(); ip.Is6() {
			s = "[" + s + "]:53"
		}
		out = append(out, s)
	}
	return
}

func bind(fd uintptr, network string, idx int) error {
	if strings.HasSuffix(network, "6") {
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, idx)
	}
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, idx)
}
