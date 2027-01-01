package netif

import (
	"encoding/binary"
	"net/netip"
	"regexp"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Чужие VPN не годятся никогда.
var tunnel = regexp.MustCompile(`(?i)amnezia|wireguard|wintun|openvpn|tap-|\btun\b|vpn|warp|hamachi|sing-?box|tailscale|zerotier|radmin|meta tunnel|bluetooth`)

// Карты виртуальных машин берём, только если другой нет: при внешнем
// коммутаторе Hyper-V через такую карту идёт весь интернет.
var virtual = regexp.MustCompile(`(?i)virtualbox|vmware|hyper-v|vethernet`)

// Find выбирает включённую настоящую карту с самым дешёвым выходом в интернет.
func Find() (Card, error) {
	size := uint32(32 << 10)
	for range 4 {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_GATEWAYS|windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST, 0, first, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return Card{}, err
		}
		best, metric := Card{}, ^uint64(0)
		for a := first; a != nil; a = a.Next {
			const ethernet, ppp, wifi, wwan, wwan2 = 6, 23, 71, 243, 244
			name, desc := windows.UTF16PtrToString(a.FriendlyName), windows.UTF16PtrToString(a.Description)
			switch a.IfType {
			case ethernet, wifi, ppp, wwan, wwan2:
			default:
				continue
			}
			if a.OperStatus != windows.IfOperStatusUp || a.FirstGatewayAddress == nil || a.IfIndex == 0 || tunnel.MatchString(name+" "+desc) {
				continue
			}
			m := uint64(a.Ipv4Metric)
			if virtual.MatchString(name + " " + desc) {
				m += 1 << 32
			}
			if m >= metric {
				continue
			}
			c := Card{Index: int(a.IfIndex), Name: name}
			for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
				if ip, ok := netip.AddrFromSlice(d.Address.IP()); ok {
					ip = ip.Unmap()
					if !ip.IsLinkLocalUnicast() && !strings.HasPrefix(ip.String(), "fec0:") {
						c.DNS = append(c.DNS, hostport(ip))
					}
				}
			}
			best, metric = c, m
		}
		if best.Index == 0 {
			return Card{}, ErrNone
		}
		return best, nil
	}
	return Card{}, ErrNone
}

func hostport(ip netip.Addr) string {
	if ip.Is6() {
		return "[" + ip.String() + "]:53"
	}
	return ip.String()
}

func bind(fd uintptr, network string, idx int) error {
	const ipUnicastIf, ipv6UnicastIf = 31, 31
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(idx))
	err4 := windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIf, int(*(*uint32)(unsafe.Pointer(&b[0]))))
	if strings.HasSuffix(network, "6") {
		return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, ipv6UnicastIf, idx)
	}
	return err4
}
