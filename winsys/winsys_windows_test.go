package winsys

import (
	"os"
	"path/filepath"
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

func TestPorts(t *testing.T) {
	for _, c := range []struct {
		in     string
		want   string
		shared int
	}{
		{"Protocol tcp Dynamic Port Range\r\nStart Port      : 49152\r\nNumber of Ports : 16384\r\n", "tcp: начало 49152, количество 16384 (49152-65535)", 0},
		{"Диапазон\r\nНачальный порт : 1025\r\nЧисло портов : 64510\r\n", "tcp: начало 1025, количество 64510 (1025-65534)", 1000},
		{"Начальный порт : 1025\r\nЧисло портов : 5000\r\n", "tcp: начало 1025, количество 5000 (1025-6024)", 0},
		{"Начальный порт : 41500\r\nЧисло портов : 10000\r\n", "tcp: начало 41500, количество 10000 (41500-51499)", 500},
		{"", "tcp: не прочитались (не поняла ответ netsh)", 0},
	} {
		p := parsePorts("tcp", c.in)
		if p.String() != c.want || p.Shared() != c.shared {
			t.Errorf("%q: %q, общих %d", c.in, p, p.Shared())
		}
	}
}

func TestReady(t *testing.T) {
	p := filepath.Join(t.TempDir(), "engine.log")
	if ready(p) {
		t.Error("журнала ещё нет")
	}
	os.WriteFile(p, []byte("we have 3 user defined desync profile(s)\n"), 0o644)
	if ready(p) {
		t.Error("перехват ещё не начался")
	}
	os.WriteFile(p, []byte("windivert initialized. capture is started.\n"), 0o644)
	if !ready(p) {
		t.Error("не увидела начало перехвата")
	}
}

func TestNarrow(t *testing.T) {
	if narrow("", "a or b") != "a or b" {
		t.Fatal("без добавки фильтр не меняется")
	}
	if got := narrow("ifIdx == 7", "a or b"); got != "(ifIdx == 7) and (a or b)" {
		t.Fatal(got)
	}
}
