// Package conn понимает подключения: файлы AmneziaWG и WireGuard, ссылки
// vless, vmess, trojan, ss, hysteria2, tuic, socks и подписки. Результат это
// описание сервера в том виде, в каком его ждёт движок mihomo.
package conn

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Node это один сервер.
type Node struct {
	Name  string         `json:"name"`
	Kind  string         `json:"kind"`  // что показать человеку: AmneziaWG, VLESS...
	Proxy map[string]any `json:"proxy"` // поля mihomo, имя внутри не используется
}

// Server отдаёт адрес сервера без порта.
func (n Node) Server() string { s, _ := n.Proxy["server"].(string); return s }

// Errors, которые видит человек.
var (
	ErrEmpty   = errors.New("тут нет ни одного подключения")
	ErrPremium = errors.New("это ключ подписки Amnezia, он работает только в самой Amnezia. Открой личный кабинет Amnezia, раздел «Файлы конфигурации», скачай файл .conf для нужной страны и добавь его сюда")
)

// Parse разбирает то, что человек вставил или выбрал файлом. Второе значение
// это предупреждения о пропущенных строках, ключей в них нет.
func Parse(name, text string) ([]Node, []string, error) {
	text = strings.TrimSpace(strings.TrimPrefix(text, "\ufeff"))
	if text == "" {
		return nil, nil, ErrEmpty
	}
	if strings.Contains(strings.ToLower(text), "[interface]") {
		n, err := parseWG(name, text)
		if err != nil {
			return nil, nil, err
		}
		return []Node{n}, nil, nil
	}
	if strings.HasPrefix(text, "vpn://") {
		return parseAmnezia(name, text)
	}
	if !strings.Contains(text, "://") {
		if b, err := b64(strings.Join(strings.Fields(text), "")); err == nil && strings.Contains(string(b), "://") {
			text = string(b)
		}
	}
	if nodes := parseClash(text); len(nodes) > 0 {
		return unique(nodes), nil, nil
	}
	var nodes []Node
	var warn []string
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		n, err := parseLink(line)
		if err != nil {
			warn = append(warn, fmt.Sprintf("строка %d пропущена: %v", i+1, err))
			continue
		}
		if name != "" && !strings.Contains(text, "\n") {
			n.Name = name
		}
		nodes = append(nodes, n)
	}
	if len(nodes) == 0 {
		if len(warn) > 0 {
			return nil, warn, errors.New(warn[0])
		}
		return nil, nil, ErrEmpty
	}
	return unique(nodes), warn, nil
}

// IsSubscription: одна строка с обычным адресом сайта это подписка.
func IsSubscription(text string) bool {
	text = strings.TrimSpace(text)
	return !strings.ContainsAny(text, " \n\t") && strings.HasPrefix(strings.ToLower(text), "https://")
}

// parseClash читает список серверов из подписки в формате Clash. Берёт только
// серверы: правила, DNS и всё остальное из чужого файла не действует.
func parseClash(text string) (out []Node) {
	if !strings.Contains(text, "proxies:") {
		return nil
	}
	var f struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if yaml.Unmarshal([]byte(text), &f) != nil {
		return nil
	}
	for _, p := range f.Proxies {
		typ, _ := p["type"].(string)
		kind, ok := kinds[typ]
		srv, _ := p["server"].(string)
		if !ok || srv == "" {
			continue
		}
		if typ == "wireguard" && p["amnezia-wg-option"] != nil {
			kind = "AmneziaWG"
		}
		name := fmt.Sprint(p["name"])
		// Чужой файл не должен решать, через какую карту и куда идти.
		for _, k := range []string{"name", "dialer-proxy", "interface-name", "routing-mark"} {
			delete(p, k)
		}
		out = append(out, Node{Name: name, Kind: kind, Proxy: p})
	}
	return
}

var kinds = map[string]string{"vless": "VLESS", "vmess": "VMess", "trojan": "Trojan", "ss": "Shadowsocks",
	"hysteria2": "Hysteria2", "tuic": "TUIC", "wireguard": "WireGuard", "socks5": "SOCKS5", "http": "HTTP",
	"hysteria": "Hysteria", "anytls": "AnyTLS", "ssh": "SSH"}

// unique делает имена разными: движок не принимает одинаковые.
func unique(ns []Node) []Node {
	seen := map[string]bool{}
	for i := range ns {
		base := strings.TrimSpace(ns[i].Name)
		if base == "" {
			base = ns[i].Server()
		}
		name := base
		for k := 2; seen[name]; k++ {
			name = fmt.Sprintf("%s (%d)", base, k)
		}
		seen[name], ns[i].Name = true, name
	}
	return ns
}

func hostPort(s string) (string, int, error) {
	h, p, err := net.SplitHostPort(strings.TrimSpace(s))
	if err != nil {
		return "", 0, errors.New("не понятен адрес сервера")
	}
	n, err := port(p)
	return h, n, err
}

func port(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, errors.New("не понятен порт сервера")
	}
	return n, nil
}
