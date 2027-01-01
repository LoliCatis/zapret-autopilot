package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

var hosts = []string{"www.youtube.com", "rr3---sn-test1.googlevideo.com", "redirector.googlevideo.com", "discord.com",
	"gateway.discord.gg", "store.steampowered.com", "github.com", "ya.ru", "vk.com"}

type world struct {
	mu    sync.Mutex
	ports []int
	noUDP bool
	cut   bool // обрыв после 16 КБ
	reset string
	once  bool // оборвать только первое соединение
}

func (w *world) saw(addr string) {
	_, p, _ := net.SplitHostPort(addr)
	n, _ := net.LookupPort("tcp", p)
	w.mu.Lock()
	w.ports = append(w.ports, n)
	w.mu.Unlock()
}

func setup(t *testing.T) (*world, *Prober) {
	w := &world{}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"}, DNSNames: hosts,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	h := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.saw(r.RemoteAddr)
		switch {
		case r.Host == "gateway.discord.gg":
			c, b, err := rw.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			msg := `{"t":null,"s":null,"op":10,"d":{"heartbeat_interval":41250,"_trace":["` + strings.Repeat("x", 100) + `"]}}`
			b.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			b.Write([]byte{0x81, 126, byte(len(msg) >> 8), byte(len(msg))})
			b.WriteString(msg)
			b.Flush()
		case strings.HasPrefix(r.Host, "www.youtube.com") && r.URL.Path == "/watch":
			io.WriteString(rw, `"https://rr3---sn-test1.googlevideo.com/x"`)
			io.WriteString(rw, strings.Repeat("a", 16<<10))
			if w.cut {
				rw.(http.Flusher).Flush()
				panic(http.ErrAbortHandler)
			}
			io.WriteString(rw, strings.Repeat("a", 100<<10))
		case strings.HasPrefix(r.Host, "discord.com"):
			io.WriteString(rw, `{"url":"wss://gateway.discord.gg"}`)
		default:
			rw.WriteHeader(204)
		}
	})
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	srv := &http.Server{Handler: h, TLSConfig: &tls.Config{NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(c *tls.ClientHelloInfo) (*tls.Certificate, error) {
			w.mu.Lock()
			hit := w.reset != "" && c.ServerName == w.reset
			if hit && w.once {
				w.reset = ""
			}
			w.mu.Unlock()
			if hit {
				c.Conn.(*net.TCPConn).SetLinger(0)
				c.Conn.Close()
			}
			return &cert, nil
		}}}
	go srv.ServeTLS(ln, "", "")
	t.Cleanup(func() { srv.Close() })
	// В Wine сокеты UDP для Go не открываются, тогда QUIC просто не отвечает.
	if up, err := net.ListenPacket("udp4", "127.0.0.1:"+port); err == nil {
		h3 := &http3.Server{Handler: h, TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}})}
		go h3.Serve(up)
		t.Cleanup(func() { h3.Close(); up.Close() })
	} else {
		t.Log("QUIC не проверен:", err)
		w.noUDP = true
	}

	return w, &Prober{Roots: pool, Port: port, Timeout: 3 * time.Second,
		Resolve: func(context.Context, string) ([]string, error) { return []string{"127.0.0.1"}, nil }}
}

func TestAllPassInLane(t *testing.T) {
	w, p := setup(t)
	r := p.Full(context.Background(), true, false)
	for n, c := range r {
		if !c.OK && !(n == YTQuic && w.noUDP) {
			t.Errorf("%s: %s", n, c.Detail)
		}
	}
	if len(r) != 7 || !r.Pass(r) {
		t.Errorf("отчёт %v", r)
	}
	if p.node != "rr3---sn-test1.googlevideo.com" {
		t.Errorf("узел %q", p.node)
	}
	for _, x := range w.ports {
		if x < LaneLo || x > LaneHi {
			t.Errorf("проверка ушла с порта %d", x)
		}
	}
	w.ports = nil
	p.Full(context.Background(), false, false)
	for _, x := range w.ports {
		if x >= LaneLo && x <= LaneHi {
			t.Errorf("обычная проверка попала на отдельный порт %d", x)
		}
	}
	if !p.Online(context.Background()) {
		t.Error("интернет не виден")
	}
}

func TestCutAt16KB(t *testing.T) {
	w, p := setup(t)
	w.cut = true
	r := p.Full(context.Background(), true, false)
	if r[YTWeb].OK || r.Pass(r) {
		t.Error("обрыв после 16 КБ не замечен")
	}
	if !r[DCApi].OK {
		t.Errorf("Discord тут ни при чём: %+v", r[DCApi])
	}
}

func TestReset(t *testing.T) {
	w, p := setup(t)
	w.reset = "discord.com"
	c := p.One(context.Background(), DCApi, true)
	if c.OK || c.Detail == "" {
		t.Errorf("обрыв рукопожатия не замечен: %+v", c)
	}
}

// Запрет сам рвёт первое соединение с новым видеоузлом, браузер открывает второе.
func TestFirstResetIsNotBlock(t *testing.T) {
	w, p := setup(t)
	w.reset, w.once = "redirector.googlevideo.com", true
	if c := p.One(context.Background(), YTVideo, false); !c.OK {
		t.Fatal(c.Detail)
	}
	w.reset, w.once = "redirector.googlevideo.com", false
	if c := p.One(context.Background(), YTVideo, false); c.OK {
		t.Fatal("настоящий обрыв не замечен")
	}
}

func TestRegularOnlyIfWorkedBefore(t *testing.T) {
	r := Report{YTWeb: {OK: true}, YTVideo: {OK: true}, DCApi: {OK: true}, DCGate: {OK: true}, GitHub: {OK: true}}
	if !r.Pass(Report{GitHub: {OK: true}}) {
		t.Error("Steam не работал и раньше, винить стратегию нельзя")
	}
	if r.Pass(Report{Steam: {OK: true}}) {
		t.Error("стратегия сломала Steam, а это не замечено")
	}
}
