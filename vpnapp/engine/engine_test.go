package engine

import (
	"context"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"zapretvpn/conn"
)

func plan() Plan {
	return Plan{Mode: ModeApps, Pick: -1, Nodes: []conn.Node{
		{Name: "секретное имя", Proxy: map[string]any{"type": "ss", "server": "h.example.com", "port": 1, "cipher": "aes-256-gcm", "password": "p"}},
		{Name: "два", Proxy: map[string]any{"type": "ss", "server": "192.0.2.1", "port": 1, "cipher": "aes-256-gcm", "password": "p"}}},
		Apps: []App{{Exe: "Discord.exe"}, {Dir: "/Applications/Safari.app"}, {Dir: "/Applications/A+B (1).app"}}, Sites: []string{"https://www.Example.com/x", "пример.рф"},
		DNS: []string{"192.168.0.1"}, Relay: &Relay{Port: 5, User: "u", Pass: "p"}, Self: "ZapretVPN", Blocked: []string{"youtube.com"}, Control: "127.0.0.1:1", Secret: "s"}
}

func TestRules(t *testing.T) {
	p := plan()
	r, err := Rules(p)
	if err != nil {
		t.Fatal(err)
	}
	at := func(s string) int {
		i := slices.Index(r, s)
		if i < 0 {
			t.Fatalf("нет правила %q в\n%s", s, strings.Join(r, "\n"))
		}
		return i
	}
	// Порядок решает всё: дом, мы сами, приложения, запрет, остальное.
	order := []string{"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve", "PROCESS-NAME,ZapretVPN,DIRECT", "PROCESS-NAME,Discord.exe,VPN", "PROCESS-NAME,Discord.exe,REJECT",
		"PROCESS-NAME,com.apple.WebKit.Networking,VPN", `PROCESS-PATH-REGEX,^/Applications/A\+B \(1\)\.app/,VPN`,
		"DOMAIN-SUFFIX,example.com,VPN", "DOMAIN-SUFFIX,xn--e1afmkfd.xn--p1ai,VPN", "DOMAIN-SUFFIX,youtube.com,ZAPRET", "DOMAIN-SUFFIX,youtube.com,REJECT", "MATCH,DIRECT"}
	for i := 1; i < len(order); i++ {
		if at(order[i-1]) >= at(order[i]) {
			t.Errorf("%q должно быть выше %q", order[i-1], order[i])
		}
	}
	p.Mode = ModeAll
	if r, _ = Rules(p); r[len(r)-2] != "MATCH,VPN" || strings.Contains(strings.Join(r, "\n"), "ZAPRET") {
		t.Error(r)
	}
	p.Mode = ModeNone
	if r, _ = Rules(p); strings.Contains(strings.Join(r, "\n"), ",VPN") {
		t.Error(r)
	}
	for _, a := range []App{{Exe: "a,DIRECT"}, {Exe: "a\nb"}, {Dir: "/x,y.app"}, {}} {
		if _, err := appRules(a); err == nil {
			t.Errorf("принято %+v", a)
		}
	}
}

func TestConfig(t *testing.T) {
	p := plan()
	b, err := Config(p)
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Groups []struct {
			Name    string
			Proxies []string
		} `yaml:"proxy-groups"`
	}
	if yaml.Unmarshal(b, &c) != nil || c.Groups[1].Proxies[0] != Auto {
		t.Fatal(string(b))
	}
	p.Pick = 1
	b, _ = Config(p)
	yaml.Unmarshal(b, &c)
	if c.Groups[1].Proxies[0] != "node-1" || strings.Contains(string(b), "секретное") || p.Nodes[0].Proxy["name"] != nil {
		t.Fatal(string(b))
	}
	p.Nodes = nil
	if _, err := Config(p); err == nil {
		t.Error("без подключения нельзя")
	}
	if strings.Contains(string(Idle("a", "s")), "password") {
		t.Error("в пустых настройках ключи")
	}
}

func TestSite(t *testing.T) {
	for in, want := range map[string]string{"HTTPS://www.Site.ru:443/a?b": "site.ru", "*.x.com": "x.com", "1.2.3.4": "", "a,b.com": "", "localhost": "", "": ""} {
		if got := Site(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// TestReal отдаёт настройки настоящему движку: MIHOMO=путь go test ./engine
func TestReal(t *testing.T) {
	exe := os.Getenv("MIHOMO")
	if exe == "" {
		t.Skip("нет MIHOMO")
	}
	links, err := os.ReadFile(os.Getenv("LINKS"))
	p := plan()
	if err == nil {
		ns, warn, err := conn.Parse("", string(links))
		if err != nil || len(warn) > 0 {
			t.Fatal(warn, err)
		}
		p.Nodes = append(p.Nodes, ns...)
	}
	b, err := Config(p)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(context.Background(), exe, "-t", "-d", t.TempDir(), "-f", "-")
	cmd.Stdin = strings.NewReader(string(b))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
