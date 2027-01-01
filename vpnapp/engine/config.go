// Package engine готовит настройки для mihomo и управляет им. Mihomo это
// отдельная программа: она ведёт VPN и решает, какое приложение куда идёт.
package engine

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"zapretvpn/conn"
)

// Mode говорит, что пускать через VPN.
type Mode string

const (
	ModeApps Mode = "apps" // выбранные приложения и сайты
	ModeAll  Mode = "all"  // всё
	ModeNone Mode = "none" // ничего, работает только запрет
)

// App это выбранное приложение. Заполнено одно из двух.
type App struct {
	Exe string `json:"exe,omitempty"` // Windows: имя файла программы
	Dir string `json:"dir,omitempty"` // Мак: папка .app
}

// Group и Auto это имена внутри mihomo.
const (
	Group  = "VPN"
	Auto   = "AUTO"
	zapret = "ZAPRET"
	node   = "node-" // настоящие имена серверов в движок не попадают
)

// NodeName это имя сервера номер i внутри движка.
func NodeName(i int) string { return fmt.Sprintf("%s%d", node, i) }

// Relay это встроенный запрет для Мака: местный SOCKS5.
type Relay struct {
	Port       int
	User, Pass string
}

// Plan это всё, что нужно для настроек движка.
type Plan struct {
	Mode    Mode
	Nodes   []conn.Node
	Pick    int // номер сервера; -1: самый быстрый
	Apps    []App
	Sites   []string
	DNS     []string // DNS настоящей сети
	Device  string   // имя туннеля; на Маке пусто
	Relay   *Relay
	Self    string   // имя нашей программы
	Blocked []string // сайты для Relay
	Secret  string
	Control string // адрес управления
	Tun     bool
}

// Blocked это сайты, которые на Маке идут через встроенный запрет.
var Blocked = []string{"youtube.com", "youtu.be", "youtube-nocookie.com", "googlevideo.com", "ytimg.com", "ggpht.com",
	"youtubei.googleapis.com", "youtubeembeddedplayer.googleapis.com", "youtube.googleapis.com", "yt.be",
	"jnn-pa.googleapis.com", "discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media",
	"discordcdn.com", "discord.dev", "discord.new", "discord.gift", "discordstatus.com", "dis.gd"}

// Домашняя сеть и служебные адреса всегда идут напрямую.
var local = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32"}

var siteRe = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)+[a-z0-9-]{2,}$`)

// Site приводит введённый адрес сайта к имени. Пусто: это не имя сайта.
func Site(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if _, r, ok := strings.Cut(s, "://"); ok {
		s = r
	}
	s, _, _ = strings.Cut(s, "/")
	s, _, _ = strings.Cut(s, ":")
	s = strings.TrimPrefix(strings.TrimPrefix(strings.Trim(s, "."), "*."), "www.")
	if p := puny(s); p != "" {
		s = p
	}
	if !siteRe.MatchString(s) || regexp.MustCompile(`^[\d.]+$`).MatchString(s) {
		return ""
	}
	return s
}

// appRules: правила для приложения без назначения. На Windows сравнивается имя
// программы: у Discord папка меняется с каждым обновлением.
func appRules(a App) ([]string, error) {
	switch {
	case a.Exe != "":
		if strings.ContainsAny(a.Exe, ",\r\n/\\\"") {
			return nil, fmt.Errorf("странное имя программы %q", a.Exe)
		}
		return []string{"PROCESS-NAME," + a.Exe}, nil
	case strings.HasSuffix(a.Dir, ".app"):
		if strings.ContainsAny(a.Dir, ",\r\n") {
			return nil, fmt.Errorf("странная папка программы %q", a.Dir)
		}
		out := []string{"PROCESS-PATH-REGEX,^" + regexp.QuoteMeta(a.Dir) + "/"}
		if strings.HasSuffix(a.Dir, "/Safari.app") {
			// У Safari сетью занимается общий процесс системы.
			out = append(out, `PROCESS-NAME,com.apple.WebKit.Networking`)
		}
		return out, nil
	}
	return nil, errors.New("пустое приложение")
}

// Rules собирает правила сверху вниз: первое подошедшее решает.
func Rules(p Plan) ([]string, error) {
	var r []string
	for _, c := range local {
		r = append(r, "IP-CIDR,"+c+",DIRECT,no-resolve")
	}
	r = append(r, "IP-CIDR6,::1/128,DIRECT,no-resolve", "IP-CIDR6,fc00::/7,DIRECT,no-resolve", "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
		"IP-CIDR6,ff00::/8,DIRECT,no-resolve", "DOMAIN-SUFFIX,local,DIRECT", "DOMAIN-SUFFIX,lan,DIRECT")
	// Второе такое же правило с REJECT ловит то, что сервер VPN передать не
	// умеет (UDP). Без него оно молча ушло бы мимо VPN.
	vpn := func(m string) { r = append(r, m+","+Group, m+",REJECT") }
	if p.Mode == ModeAll {
		vpn("MATCH")
		return r, nil
	}
	if p.Relay != nil && p.Self != "" && !strings.ContainsAny(p.Self, ",\r\n") {
		// Страховка: соединение запрета не должно вернуться к нему же по кругу.
		r = append(r, "PROCESS-NAME,"+p.Self+",DIRECT")
	}
	if p.Mode == ModeApps {
		for _, a := range p.Apps {
			ms, err := appRules(a)
			if err != nil {
				return nil, err
			}
			for _, m := range ms {
				vpn(m)
			}
		}
		for _, s := range p.Sites {
			if s = Site(s); s != "" {
				vpn("DOMAIN-SUFFIX," + s)
			}
		}
	}
	if p.Relay != nil {
		for _, s := range p.Blocked {
			r = append(r, "DOMAIN-SUFFIX,"+s+","+zapret, "DOMAIN-SUFFIX,"+s+",REJECT") // QUIC: браузер перейдёт на TCP
		}
	}
	return append(r, "MATCH,DIRECT"), nil
}

type dict = map[string]any

// Config собирает настройки. В них есть ключи: на диск их не писать.
func Config(p Plan) ([]byte, error) {
	needVPN := p.Mode != ModeNone
	if needVPN && len(p.Nodes) == 0 {
		return nil, errors.New("сначала добавь подключение")
	}
	rules, err := Rules(p)
	if err != nil {
		return nil, err
	}
	if len(p.DNS) == 0 {
		return nil, errors.New("не нашла DNS этой сети")
	}
	c := base(p)
	c["ipv6"] = true
	c["tun"] = dict{"enable": p.Tun, "stack": "gvisor", "device": p.Device, "auto-route": true, "auto-detect-interface": true,
		"strict-route": true, "dns-hijack": []string{"any:53", "tcp://any:53"}, "mtu": 1500,
		"inet6-address": []string{"fdfe:dcba:9876::1/126"}}
	c["dns"] = dict{"enable": true, "ipv6": false, "enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.1/16",
		"fake-ip-filter":     []string{"+.lan", "+.local", "+.home.arpa", "+.msftconnecttest.com", "+.msftncsi.com", "captive.apple.com", "+.stun.*.*", "time.*.com"},
		"default-nameserver": p.DNS, "nameserver": p.DNS, "proxy-server-nameserver": p.DNS, "direct-nameserver": p.DNS}
	// Имя сайта видно и тогда, когда приложение само нашло адрес.
	c["sniffer"] = dict{"enable": true, "parse-pure-ip": true, "force-dns-mapping": true, "override-destination": true,
		"sniff": dict{"TLS": dict{"ports": []any{443, 8443}}, "HTTP": dict{"ports": []any{80}}, "QUIC": dict{"ports": []any{443}}}}
	var proxies, groups []dict
	if needVPN {
		var names []string
		for i, n := range p.Nodes {
			d := dict{}
			for k, v := range n.Proxy {
				d[k] = v
			}
			d["name"] = NodeName(i)
			proxies, names = append(proxies, d), append(names, NodeName(i))
		}
		groups = append(groups, dict{"name": Auto, "type": "url-test", "proxies": names, "url": TestURL, "interval": 300, "tolerance": 80, "lazy": true})
		first := Auto
		if p.Pick >= 0 && p.Pick < len(names) {
			first = names[p.Pick]
		}
		all := []string{first}
		for _, n := range append([]string{Auto}, names...) {
			if n != first {
				all = append(all, n)
			}
		}
		groups = append(groups, dict{"name": Group, "type": "select", "proxies": all})
	}
	if p.Relay != nil {
		proxies = append(proxies, dict{"name": zapret, "type": "socks5", "server": "127.0.0.1", "port": p.Relay.Port,
			"username": p.Relay.User, "password": p.Relay.Pass, "udp": false})
	}
	c["proxies"], c["proxy-groups"], c["rules"] = proxies, groups, rules
	return yaml.Marshal(c)
}

// TestURL проверяет, что через VPN есть интернет.
const TestURL = "https://www.gstatic.com/generate_204"

func base(p Plan) dict {
	return dict{"mode": "rule", "log-level": "warning", "allow-lan": false, "find-process-mode": "always",
		"unified-delay": true, "tcp-concurrent": true, "external-controller": p.Control, "secret": p.Secret,
		"profile":         dict{"store-selected": false, "store-fake-ip": false},
		"geo-auto-update": false}
}

// Idle это настройки для запуска: ключей в них нет, туннель выключен.
// Настоящие настройки движок получает потом, прямо в память.
func Idle(control, secret string) []byte {
	c := base(Plan{Control: control, Secret: secret})
	c["dns"], c["tun"] = dict{"enable": false}, dict{"enable": false}
	c["rules"] = []string{"MATCH,DIRECT"}
	b, _ := yaml.Marshal(c)
	return b
}
