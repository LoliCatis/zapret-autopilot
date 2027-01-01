//go:build linux

// Fakenet изображает интернет с фильтром провайдера для проверки e2e.sh:
// DNS, сайты с настоящим TLS и обрыв, если имя запрещённого сайта пришло целиком.
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

var site = flag.String("site", "203.0.113.10", "адрес всех сайтов")
var dns = flag.String("dns", "10.9.0.1:53", "адрес DNS")
var user = flag.String("user", "10.9.0.2", "адрес человека без VPN")
var ca = flag.String("ca", "ca.pem", "куда положить сертификат")

func main() {
	flag.Parse()
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fakenet"},
		DNSNames: []string{"*.youtube.com", "*.googlevideo.com", "discord.com", "*.discord.gg", "store.steampowered.com",
			"github.com", "ya.ru", "vk.com", "www.gstatic.com", "example.com", "*.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der := must(x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key))
	pemb := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(*ca, pemb, 0o644); err != nil {
		panic(err)
	}
	go names()
	l := must(net.Listen("tcp4", *site+":443"))
	srv := &http.Server{Handler: http.HandlerFunc(sites), TLSConfig: &tls.Config{
		NextProtos: []string{"http/1.1"}, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}}
	fmt.Println(srv.ServeTLS(filter{l}, "", ""))
}

// names отвечает на любой вопрос DNS одним адресом.
func names() {
	c := must(net.ListenPacket("udp4", *dns))
	b := make([]byte, 1500)
	ip := [4]byte(net.ParseIP(*site).To4())
	for {
		n, from, err := c.ReadFrom(b)
		var m dnsmessage.Message
		if err != nil || m.Unpack(b[:n]) != nil || len(m.Questions) == 0 {
			continue
		}
		q := m.Questions[0]
		m.Response, m.Additionals = true, nil
		if q.Type == dnsmessage.TypeA {
			m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60},
				Body: &dnsmessage.AResource{A: ip}}}
		}
		if out, err := m.Pack(); err == nil {
			c.WriteTo(out, from)
		}
	}
}

// filter это фильтр провайдера. Смотрит только первый пакет, как настоящий.
type filter struct{ net.Listener }

func (f filter) Accept() (net.Conn, error) {
	for {
		c, err := f.Listener.Accept()
		if err != nil {
			return nil, err
		}
		host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		if host != *user { // пришёл из VPN: фильтр этого не видит
			return c, nil
		}
		return &lazy{Conn: c}, nil
	}
}

// lazy смотрит первый пакет при первом чтении, чтобы не задерживать остальных.
type lazy struct {
	net.Conn
	r io.Reader
}

func (l *lazy) Read(b []byte) (int, error) {
	if l.r == nil {
		first := make([]byte, 64<<10)
		n, err := l.Conn.Read(first)
		if err != nil {
			return 0, err
		}
		for _, bad := range []string{"youtube", "googlevideo", "discord"} {
			if bytes.Contains(first[:n], []byte(bad)) {
				l.Conn.(*net.TCPConn).SetLinger(0)
				l.Conn.Close()
				return 0, io.ErrClosedPipe
			}
		}
		l.r = io.MultiReader(bytes.NewReader(first[:n]), l.Conn)
	}
	return l.r.Read(b)
}

func sites(w http.ResponseWriter, r *http.Request) {
	from, _, _ := net.SplitHostPort(r.RemoteAddr)
	switch {
	case r.Host == "gateway.discord.gg":
		c, b, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		msg := `{"op":10,"d":{"heartbeat_interval":41250}}`
		b.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		b.Write([]byte{0x81, byte(len(msg))})
		b.WriteString(msg)
		b.Flush()
		bufio.NewReader(c).ReadByte()
	case r.URL.Path == "/generate_204":
		w.WriteHeader(204)
	case r.URL.Path == "/watch":
		io.WriteString(w, `"https://rr3---sn-test1.googlevideo.com/x"`+strings.Repeat("a", 200<<10))
	case r.Host == "discord.com":
		io.WriteString(w, `{"url":"wss://gateway.discord.gg"}`)
	default:
		fmt.Fprintln(w, from)
	}
}
