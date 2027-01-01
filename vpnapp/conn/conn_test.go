package conn

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// Ключи выдуманные: 32 одинаковых байта.
func fake(c byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{c}, 32)) }

func awgFile(extra string) string {
	return "[Interface]\nPrivateKey = " + fake(1) + "\nAddress = 10.8.0.2/32, fd00::2/128\nDNS = 1.1.1.1, 1.0.0.1\nMTU = 1280\nPostUp = rm -rf /\n" +
		"Jc = 4\nJmin = 40\nJmax = 90\nS1 = 30\nH1 = 100-200\nI1 = <b 0xc0><r 10>\nI2 = \n" + extra +
		"[Peer]\nPublicKey = " + fake(2) + "\nPresharedKey = " + fake(3) + "\nEndpoint = 192.0.2.1:51820 # сервер\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n"
}

func one(t *testing.T, text string) Node {
	t.Helper()
	ns, warn, err := Parse("", text)
	if err != nil || len(ns) != 1 || len(warn) != 0 {
		t.Fatalf("%v %v %v", ns, warn, err)
	}
	return ns[0]
}

func TestAmneziaFile(t *testing.T) {
	n := one(t, "\ufeff"+strings.ReplaceAll(awgFile("HeaderProtectionKey = "+fake(4)+"\nRandomTrailers = on\n"), "\n", "\r\n"))
	o := n.Proxy["amnezia-wg-option"].(map[string]any)
	if n.Kind != "AmneziaWG 3" || n.Server() != "192.0.2.1" || n.Proxy["port"] != 51820 || n.Proxy["ip"] != "10.8.0.2/32" ||
		o["jc"] != 4 || o["h1"] != "100-200" || o["random-trailers"] != true || o["version"] != 3 || o["i2"] != nil || n.Proxy["persistent-keepalive"] != 25 {
		t.Fatalf("%+v", n)
	}
	if n := one(t, awgFile("")); n.Kind != "AmneziaWG" {
		t.Fatal(n.Kind)
	}
	for _, bad := range []string{awgFile("NewThing = 1\n"), strings.Replace(awgFile(""), fake(1), "abc", 1),
		awgFile("") + "[Peer]\nPublicKey = " + fake(5) + "\n", "[Interface]\n"} {
		if _, _, err := Parse("", bad); err == nil {
			t.Error("плохой файл принят")
		} else if strings.Contains(err.Error(), fake(1)) {
			t.Error("ключ попал в ошибку")
		}
	}
}

func vpnKey(v any) string {
	js, _ := json.Marshal(v)
	var b bytes.Buffer
	binary.Write(&b, binary.BigEndian, uint32(len(js)))
	z := zlib.NewWriter(&b)
	z.Write(js)
	z.Close()
	return "vpn://" + base64.RawURLEncoding.EncodeToString(b.Bytes())
}

func TestAmneziaKey(t *testing.T) {
	last, _ := json.Marshal(map[string]string{"config": strings.Replace(awgFile(""), "1.1.1.1, 1.0.0.1", "$PRIMARY_DNS, $SECONDARY_DNS", 1)})
	n := one(t, vpnKey(map[string]any{"description": "Дом", "dns1": "9.9.9.9", "dns2": "8.8.8.8",
		"containers": []any{map[string]any{"container": "amnezia-awg", "awg": map[string]any{"last_config": string(last)}}}}))
	if d := n.Proxy["dns"].([]string); n.Name != "Дом" || d[0] != "9.9.9.9" {
		t.Fatalf("%+v", n)
	}
	if _, _, err := Parse("", vpnKey(map[string]any{"api_config": map[string]any{"x": 1}})); !errors.Is(err, ErrPremium) {
		t.Fatal(err)
	}
	if _, _, err := Parse("", "vpn://AAAA"); err == nil {
		t.Fatal("мусор принят")
	}
}

const id = "11111111-2222-3333-4444-555555555555"

// Links годятся и для проверки настоящим движком.
var Links = []string{
	"vless://" + id + "@a.example.com:443?type=tcp&security=reality&pbk=" + "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE" + "&sid=ab12&sni=www.example.com&fp=chrome&flow=xtls-rprx-vision#Нидерланды",
	"vless://" + id + "@a.example.com:443?type=ws&security=tls&path=%2Fws&host=b.example.com",
	"vless://" + id + "@a.example.com:443?type=grpc&security=tls&serviceName=svc",
	"trojan://pa%3Ass@a.example.com:443?sni=b.example.com#T",
	"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:secret")) + "@a.example.com:8388#S",
	"ss://" + base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:se@cret@a.example.com:8388")) + "#Old",
	"hy2://pass@a.example.com?sni=b.example.com&obfs=salamander&obfs-password=x&insecure=1#H",
	"tuic://" + id + ":pw@a.example.com:443?congestion_control=bbr&sni=b.example.com#U",
	"socks://" + base64.StdEncoding.EncodeToString([]byte("u:p")) + "@a.example.com:1080#X",
	"vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"V","add":"a.example.com","port":"443","id":"`+id+`","aid":"0","net":"ws","host":"b.example.com","path":"/p","tls":"tls"}`)),
}

func TestLinks(t *testing.T) {
	ns, warn, err := Parse("", base64.StdEncoding.EncodeToString([]byte(strings.Join(Links, "\n"))))
	if err != nil || len(warn) > 0 || len(ns) != len(Links) {
		t.Fatal(len(ns), warn, err)
	}
	if ns[0].Name != "Нидерланды" || ns[3].Proxy["password"] != "pa:ss" || ns[5].Proxy["password"] != "se@cret" ||
		ns[6].Proxy["port"] != 443 || ns[8].Proxy["username"] != "u" {
		t.Fatalf("%+v", ns)
	}
	// Пароль не должен попасть в сообщение.
	_, warn, err = Parse("", "vless://SECRET%zz@h:1\nwhat://SECRET@h:1")
	if err == nil || strings.Contains(strings.Join(warn, err.Error()), "SECRET") {
		t.Fatal(warn, err)
	}
}

func TestClash(t *testing.T) {
	ns, _, err := Parse("", "proxies:\n- {name: A, type: ss, server: h, port: 1, cipher: none, password: p, dialer-proxy: Z, interface-name: lo}\n- {name: A, type: trojan, server: h, port: 2, password: p}\n- {name: D, type: direct}\nrules:\n- MATCH,DIRECT\n")
	if err != nil || len(ns) != 2 || ns[0].Proxy["dialer-proxy"] != nil || ns[0].Proxy["interface-name"] != nil || ns[1].Name != "A (2)" {
		t.Fatal(ns, err)
	}
	if !IsSubscription(" https://sub.example.com/x ") || IsSubscription("http://a") || IsSubscription("https://a b") {
		t.Fatal("подписка")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(awgFile(""))
	for _, l := range Links {
		f.Add(l)
	}
	f.Fuzz(func(t *testing.T, s string) {
		ns, _, err := Parse("", s)
		if err == nil && len(ns) == 0 {
			t.Fatal("ни ошибки, ни серверов")
		}
	})
}
