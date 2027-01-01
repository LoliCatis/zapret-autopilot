package conn

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

type m = map[string]any

// put кладёт только непустое: пустые поля движок понимает по-своему.
func put(d m, k, v string) {
	if v != "" {
		d[k] = v
	}
}

func list(s string) (out []string) {
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return
}

func truthy(s string) bool { b, _ := strconv.ParseBool(s); return b }

func first(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func parseLink(line string) (Node, error) {
	scheme, body, ok := strings.Cut(line, "://")
	if !ok {
		return Node{}, errors.New("это не ссылка и не файл .conf")
	}
	scheme = strings.ToLower(scheme)
	if scheme == "vmess" {
		if b, err := b64(strings.TrimSpace(body)); err == nil {
			return vmessJSON(b)
		}
	}
	if scheme == "ss" {
		line = ssLegacy(line)
	}
	u, err := url.Parse(line)
	if err != nil { // сам адрес не показываем: в нём бывает пароль
		return Node{}, fmt.Errorf("ссылка %s:// повреждена", scheme)
	}
	q := u.Query()
	d := m{"server": u.Hostname()}
	if d["server"] == "" {
		return Node{}, errors.New("в ссылке нет сервера")
	}
	ps := u.Port()
	if ps == "" && strings.HasPrefix(scheme, "hy") {
		ps = "443"
	}
	if d["port"], err = port(ps); err != nil {
		return Node{}, err
	}
	user := u.User.Username()
	pass, hasPass := u.User.Password()
	d["udp"] = true
	typ := scheme
	switch scheme {
	case "vless", "vmess":
		d["uuid"] = user
		if scheme == "vless" {
			put(d, "flow", q.Get("flow"))
			if e := q.Get("encryption"); e != "none" {
				put(d, "encryption", e)
			}
		} else {
			d["alterId"], d["cipher"] = 0, first(q.Get("encryption"), "auto")
		}
		d["packet-encoding"] = first(q.Get("packetEncoding"), "xudp")
		security(d, q, "servername")
		if err := transport(d, first(q.Get("type"), "tcp"), q.Get("headerType"), q.Get("host"), first(q.Get("path"), q.Get("serviceName")), q); err != nil {
			return Node{}, err
		}
	case "trojan":
		if d["password"] = user; hasPass {
			d["password"] = user + ":" + pass
		}
		security(d, q, "sni")
		delete(d, "tls") // у trojan он есть всегда
		if err := transport(d, first(q.Get("type"), "tcp"), "", q.Get("host"), first(q.Get("path"), q.Get("serviceName")), q); err != nil {
			return Node{}, err
		}
	case "ss":
		if q.Get("plugin") != "" {
			return Node{}, errors.New("Shadowsocks с плагином пока не поддерживается")
		}
		if !hasPass {
			b, err := b64(user)
			if err != nil {
				return Node{}, errors.New("ссылка ss:// повреждена")
			}
			if user, pass, ok = strings.Cut(string(b), ":"); !ok {
				return Node{}, errors.New("ссылка ss:// повреждена")
			}
		}
		d["cipher"], d["password"] = user, pass
	case "hysteria2", "hy2":
		typ = "hysteria2"
		if d["password"] = user; hasPass {
			d["password"] = user + ":" + pass
		}
		put(d, "sni", q.Get("sni"))
		put(d, "obfs", q.Get("obfs"))
		put(d, "obfs-password", q.Get("obfs-password"))
		put(d, "fingerprint", q.Get("pinSHA256"))
		put(d, "ports", q.Get("mport"))
		if truthy(q.Get("insecure")) {
			d["skip-cert-verify"] = true
		}
		if a := list(q.Get("alpn")); a != nil {
			d["alpn"] = a
		}
	case "tuic":
		d["uuid"], d["password"] = user, pass
		put(d, "sni", q.Get("sni"))
		put(d, "congestion-controller", q.Get("congestion_control"))
		put(d, "udp-relay-mode", q.Get("udp_relay_mode"))
		d["alpn"] = []string{"h3"}
		if a := list(q.Get("alpn")); a != nil {
			d["alpn"] = a
		}
		if truthy(q.Get("allow_insecure")) {
			d["skip-cert-verify"] = true
		}
	case "socks", "socks5":
		typ = "socks5"
		if user != "" && !hasPass {
			if b, err := b64(user); err == nil {
				if a, c, ok := strings.Cut(string(b), ":"); ok {
					user, pass = a, c
				}
			}
		}
		put(d, "username", user)
		put(d, "password", pass)
	default:
		return Node{}, fmt.Errorf("ссылки %s:// не поддерживаются", scheme)
	}
	d["type"] = typ
	return Node{Name: first(u.Fragment, u.Hostname()), Kind: kinds[typ], Proxy: d}, nil
}

// ssLegacy переводит старый вид ss://base64(метод:пароль@сервер:порт) в новый.
func ssLegacy(line string) string {
	body, frag, has := strings.Cut(line[len("ss://"):], "#")
	if strings.Contains(body, "@") {
		return line
	}
	b, err := b64(body)
	if err != nil {
		return line
	}
	i := strings.LastIndex(string(b), "@")
	if i < 0 {
		return line
	}
	c, p, _ := strings.Cut(string(b[:i]), ":")
	out := "ss://" + url.UserPassword(c, p).String() + string(b[i:])
	if has {
		out += "#" + frag
	}
	return out
}

func security(d m, q url.Values, sniKey string) {
	sec := strings.ToLower(q.Get("security"))
	put(d, sniKey, first(q.Get("sni"), q.Get("peer")))
	if sec != "tls" && sec != "reality" && sec != "xtls" && sniKey != "sni" {
		return
	}
	d["tls"] = true
	d["client-fingerprint"] = first(q.Get("fp"), "chrome")
	if a := list(q.Get("alpn")); a != nil {
		d["alpn"] = a
	}
	if truthy(q.Get("allowInsecure")) || truthy(q.Get("insecure")) {
		d["skip-cert-verify"] = true
	}
	if k := q.Get("pbk"); k != "" {
		d["reality-opts"] = m{"public-key": k, "short-id": q.Get("sid")}
	}
}

func transport(d m, net, header, host, path string, q url.Values) error {
	net = strings.ToLower(net)
	hosts := m{}
	put(hosts, "Host", host)
	switch net {
	case "tcp", "raw":
		if header != "http" {
			return nil
		}
		h := m{}
		if host != "" {
			h["Host"] = list(host)
		}
		d["network"], d["http-opts"] = "http", m{"path": []string{first(path, "/")}, "headers": h}
	case "http", "h2":
		o := m{"path": first(path, "/")}
		if host != "" {
			o["host"] = list(host)
		}
		d["network"], d["h2-opts"] = "h2", o
	case "ws", "httpupgrade":
		o := m{"headers": hosts}
		if pu, err := url.Parse(path); err == nil { // ?ed=2048 это размер ранних данных
			if pq := pu.Query(); pq.Get("ed") != "" {
				if n, err := strconv.Atoi(pq.Get("ed")); err == nil && net == "ws" {
					o["max-early-data"], o["early-data-header-name"] = n, "Sec-WebSocket-Protocol"
				}
				pq.Del("ed")
				pu.RawQuery = pq.Encode()
				path = pu.String()
			}
		}
		o["path"] = first(path, "/")
		if net == "httpupgrade" {
			o["v2ray-http-upgrade"] = true
		}
		d["network"], d["ws-opts"] = "ws", o
	case "grpc":
		d["network"], d["grpc-opts"] = "grpc", m{"grpc-service-name": path}
	case "xhttp", "splithttp":
		if q.Get("extra") != "" {
			return errors.New("XHTTP с дополнительными настройками пока не поддерживается")
		}
		o := m{"path": first(path, "/")}
		put(o, "host", host)
		put(o, "mode", q.Get("mode"))
		d["network"], d["xhttp-opts"] = "xhttp", o
	default:
		return fmt.Errorf("способ передачи %q не поддерживается", net)
	}
	return nil
}

// vmessJSON читает ссылку vmess:// старого вида, внутри неё JSON.
func vmessJSON(b []byte) (Node, error) {
	var raw m
	if json.Unmarshal(b, &raw) != nil {
		return Node{}, errors.New("ссылка vmess:// повреждена")
	}
	g := func(k string) string {
		switch v := raw[k].(type) {
		case string:
			return v
		case float64:
			return strconv.FormatInt(int64(v), 10)
		}
		return ""
	}
	n, err := port(g("port"))
	if err != nil {
		return Node{}, err
	}
	if g("add") == "" || g("id") == "" {
		return Node{}, errors.New("в ссылке vmess:// нет сервера или ключа")
	}
	aid, _ := strconv.Atoi(g("aid"))
	d := m{"type": "vmess", "server": g("add"), "port": n, "uuid": g("id"), "alterId": aid, "udp": true,
		"cipher": first(g("scy"), "auto"), "packet-encoding": "xudp"}
	q := url.Values{"security": {g("tls")}, "sni": {first(g("sni"), g("host"))}, "fp": {g("fp")}, "alpn": {g("alpn")}}
	if g("tls") != "" {
		security(d, q, "servername")
	}
	if err := transport(d, first(g("net"), "tcp"), g("type"), g("host"), g("path"), url.Values{}); err != nil {
		return Node{}, err
	}
	return Node{Name: first(g("ps"), g("add")), Kind: "VMess", Proxy: d}, nil
}
