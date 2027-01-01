package conn

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

func b64(s string) ([]byte, error) {
	s = strings.TrimRight(strings.NewReplacer("-", "+", "_", "/").Replace(s), "=")
	return base64.RawStdEncoding.DecodeString(s)
}

// Поля AmneziaWG: как они называются в файле и у движка.
var awgInt = map[string]string{"jc": "jc", "jmin": "jmin", "jmax": "jmax", "s1": "s1", "s2": "s2", "s3": "s3", "s4": "s4"}
var awgStr = map[string]string{"h1": "h1", "h2": "h2", "h3": "h3", "h4": "h4",
	"i1": "i1", "i2": "i2", "i3": "i3", "i4": "i4", "i5": "i5"}
var awg3Str = map[string]string{"headerprotectionkey": "header-protection-key",
	"contentpaddingaddition": "content-padding-addition", "rekeyaftertime": "rekey-after-time",
	"rekeytimeout": "rekey-timeout", "rejectaftertime": "reject-after-time",
	"keepalivetimeout": "keepalive-timeout", "maxhandshakeattempts": "max-handshake-attempts"}
var awg3Bool = map[string]string{"randomtrailers": "random-trailers", "disablecookies": "disable-cookies", "disablecookie": "disable-cookies"}

// Эти поля касаются самой системы. Команды из файла не выполняются никогда.
var wgSkip = map[string]bool{"listenport": true, "table": true, "saveconfig": true, "preup": true, "postup": true,
	"predown": true, "postdown": true, "fwmark": true}

// parseWG читает файл AmneziaWG (1.0, 1.5, 2.0, 3.0, 3.1) или WireGuard.
func parseWG(name, text string) (Node, error) {
	p := map[string]any{"type": "wireguard", "udp": true}
	awg := map[string]any{}
	v3, section, peers := false, "", 0
	bad := func(k string, err error) (Node, error) {
		return Node{}, fmt.Errorf("в файле не понятно поле %s: %w", k, err)
	}
	key := func(v string) error { // значение ключа в ошибку не попадает
		if b, err := b64(v); err != nil || len(b) != 32 {
			return errors.New("это не ключ WireGuard")
		}
		return nil
	}
	for _, line := range strings.Split(text, "\n") {
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(line)
			if section == "[peer]" {
				peers++
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		low := strings.ToLower(k)
		if !ok || v == "" || wgSkip[low] { // пустые I2-I5 в файлах Amnezia обычны
			continue
		}
		switch {
		case section == "[interface]" && low == "privatekey":
			if err := key(v); err != nil {
				return bad(k, err)
			}
			p["private-key"] = v
		case section == "[interface]" && low == "address":
			for _, a := range strings.Split(v, ",") {
				a = strings.TrimSpace(a)
				ip, _, _ := strings.Cut(a, "/")
				ad, err := netip.ParseAddr(ip)
				if err != nil {
					return bad(k, errors.New("это не адрес"))
				}
				if f := map[bool]string{true: "ip", false: "ipv6"}[ad.Is4()]; p[f] == nil {
					p[f] = a
				}
			}
		case section == "[interface]" && low == "dns":
			var dns []string
			for _, d := range strings.Split(v, ",") {
				if ad, err := netip.ParseAddr(strings.TrimSpace(d)); err == nil {
					dns = append(dns, ad.String())
				}
			}
			if len(dns) > 0 {
				p["dns"], p["remote-dns-resolve"] = dns, true
			}
		case section == "[interface]" && low == "mtu":
			n, err := strconv.Atoi(v)
			if err != nil {
				return bad(k, errors.New("это не число"))
			}
			p["mtu"] = n
		case section == "[interface]" && awgInt[low] != "":
			n, err := strconv.Atoi(v)
			if err != nil {
				return bad(k, errors.New("это не число"))
			}
			awg[awgInt[low]] = n
		case section == "[interface]" && awgStr[low] != "":
			awg[awgStr[low]] = v
		case section == "[interface]" && awg3Str[low] != "":
			awg[awg3Str[low]], v3 = v, true
		case section == "[interface]" && awg3Bool[low] != "":
			b := strings.EqualFold(v, "true") || strings.EqualFold(v, "on") || strings.EqualFold(v, "yes") || v == "1"
			awg[awg3Bool[low]], v3 = b, true
		case section == "[peer]" && low == "publickey":
			if err := key(v); err != nil {
				return bad(k, err)
			}
			p["public-key"] = v
		case section == "[peer]" && low == "presharedkey":
			if err := key(v); err != nil {
				return bad(k, err)
			}
			p["pre-shared-key"] = v
		case section == "[peer]" && low == "endpoint":
			h, n, err := hostPort(v)
			if err != nil {
				return bad(k, err)
			}
			p["server"], p["port"] = h, n
		case section == "[peer]" && low == "persistentkeepalive":
			if s, _, _ := strings.Cut(v, "-"); s != "off" {
				if n, err := strconv.Atoi(s); err == nil {
					p["persistent-keepalive"] = n
				}
			}
		case low == "allowedips": // что пускать через VPN, решает программа
		default:
			// Незнакомое поле значит новый протокол: молча его пропустить
			// нельзя, связь просто не поднимется без объяснений.
			return Node{}, fmt.Errorf("в файле незнакомое поле %s, эта версия программы такой файл не понимает", k)
		}
	}
	switch {
	case peers != 1:
		return Node{}, errors.New("в файле должен быть ровно один сервер")
	case p["private-key"] == nil || p["public-key"] == nil || p["server"] == nil || (p["ip"] == nil && p["ipv6"] == nil):
		return Node{}, errors.New("в файле не хватает ключа, адреса или сервера")
	}
	p["allowed-ips"] = []string{"0.0.0.0/0", "::/0"}
	kind := "WireGuard"
	if len(awg) > 0 {
		kind = "AmneziaWG"
		if v3 {
			kind, awg["version"] = "AmneziaWG 3", 3
		}
		p["amnezia-wg-option"] = awg
	}
	if name == "" {
		name = kind
	}
	return Node{Name: name, Kind: kind, Proxy: p}, nil
}

// parseAmnezia раскрывает ключ vpn:// от своего сервера. Ключ подписки Premium
// так не раскрыть: настройки по нему выдаёт только сервер Amnezia.
func parseAmnezia(name, text string) ([]Node, []string, error) {
	broken := errors.New("ключ vpn:// повреждён или скопирован не целиком")
	b, err := b64(strings.Join(strings.Fields(strings.TrimPrefix(text, "vpn://")), ""))
	if err != nil || len(b) < 6 {
		return nil, nil, broken
	}
	js := b
	if b[0] != '{' { // сжатие Qt: 4 байта длины и zlib
		if n := binary.BigEndian.Uint32(b); n > 16<<20 {
			return nil, nil, broken
		}
		z, err := zlib.NewReader(bytes.NewReader(b[4:]))
		if err != nil {
			return nil, nil, broken
		}
		if js, err = io.ReadAll(io.LimitReader(z, 16<<20)); err != nil {
			return nil, nil, broken
		}
	}
	var f map[string]any
	if json.Unmarshal(js, &f) != nil {
		return nil, nil, broken
	}
	if d, ok := f["description"].(string); name == "" && ok {
		name = d
	}
	var out []Node
	cs, _ := f["containers"].([]any)
	for _, c := range cs {
		m, _ := c.(map[string]any)
		for _, proto := range []string{"awg", "wireguard"} {
			pm, _ := m[proto].(map[string]any)
			last, _ := pm["last_config"].(string)
			var lc struct {
				Config string `json:"config"`
			}
			if last == "" || json.Unmarshal([]byte(last), &lc) != nil || lc.Config == "" {
				continue
			}
			conf := lc.Config
			for i, k := range []string{"dns1", "dns2"} {
				if v, _ := f[k].(string); v != "" {
					conf = strings.ReplaceAll(conf, []string{"$PRIMARY_DNS", "$SECONDARY_DNS"}[i], v)
				}
			}
			n, err := parseWG(name, conf)
			if err != nil {
				return nil, nil, err
			}
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		if f["api_config"] != nil || f["auth_data"] != nil || f["api_key"] != nil || f["api_endpoint"] != nil {
			return nil, nil, ErrPremium
		}
		return nil, nil, errors.New("в ключе нет подключения AmneziaWG или WireGuard, остальные виды из ключей Amnezia пока не поддерживаются")
	}
	return unique(out), nil, nil
}
