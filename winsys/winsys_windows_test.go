package winsys

import (
	"strings"
	"testing"

	"zapret-autopilot/pilot"
)

func TestGuardNames(t *testing.T) {
	w := &World{Games: []string{"CS2.exe"}, Ignore: []string{"faceitservice.exe"}}
	for _, c := range []struct {
		ps   []string
		want pilot.Guard
	}{
		{[]string{"explorer.exe"}, pilot.Guard{}},
		{[]string{"cs2.exe"}, pilot.Guard{Game: "cs2.exe"}},
		{[]string{"faceitservice.exe"}, pilot.Guard{}},
		{[]string{"faceitservice.exe", "faceitclient.exe"}, pilot.Guard{Faceit: "faceitclient.exe"}},
	} {
		m := map[string]uint32{}
		for _, n := range c.ps {
			m[n] = 1
		}
		if g := w.guard(m); g != c.want {
			t.Errorf("%v: %+v", c.ps, g)
		}
	}
}

func TestIsVPN(t *testing.T) {
	for _, n := range []string{"AmneziaVPN", "wg0 WireGuard Tunnel", "OpenVPN TAP-Windows6", "happ-tun0"} {
		if !isVPN(n, "", 6) {
			t.Errorf("не узнала %s", n)
		}
	}
	for _, n := range []string{"Ethernet Realtek PCIe GbE Family Controller", "Беспроводная сеть Intel Wi-Fi 6", "vEthernet (Default Switch) Hyper-V"} {
		if isVPN(n, "", 6) {
			t.Errorf("приняла за VPN %s", n)
		}
	}
}

func TestTimestamps(t *testing.T) {
	v, err := parseTimestamps("Receive Window Auto-Tuning Level    : normal\r\nECN Capability : disabled\r\nRFC 1323 Timestamps                 : allowed\r\n")
	if v != "allowed" || err != nil {
		t.Errorf("%q %v", v, err)
	}
	if _, err := parseTimestamps("nothing"); err == nil {
		t.Error("нет ошибки")
	}
}

func TestCommandLine(t *testing.T) {
	s := CommandLine(`C:\P F\winws2.exe`, mainFilter(), "--wf-tcp-out=443")
	if !strings.HasPrefix(s, `"C:\P F\winws2.exe" --chdir --wf-raw-filter="(outbound and ((tcp.SrcPort < 41000 or tcp.SrcPort > 41999)`) || strings.Count(s, `"`) != 4 {
		t.Error(s)
	}
	for _, f := range []string{mainFilter(), probeFilter()} {
		if strings.Count(f, "(") != strings.Count(f, ")") {
			t.Error("скобки", f)
		}
	}
}

func TestPortsClash(t *testing.T) {
	for in, want := range map[string]bool{
		"Protocol tcp Dynamic Port Range\r\nStart Port      : 49152\r\nNumber of Ports : 16384\r\n": false,
		"Диапазон\r\nНачальный порт : 1025\r\nЧисло портов : 64510\r\n":                             true,
		"Начальный порт : 1025\r\nЧисло портов : 5000\r\n":                                          false,
		"": false,
	} {
		if portsClash(in) != want {
			t.Errorf("%q", in)
		}
	}
}
