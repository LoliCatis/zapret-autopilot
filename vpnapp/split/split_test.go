package split

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/proxy"
)

// grab ловит настоящий первый пакет TLS с именем host.
func grab(t *testing.T, host string) []byte {
	a, b := net.Pipe()
	go tls.Client(a, &tls.Config{ServerName: host}).Handshake()
	b.SetDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 20<<10)
	n, err := io.ReadAtLeast(b, buf, 100)
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	return buf[:n]
}

// join убирает деление записей, чтобы сравнить содержимое.
func join(b []byte) (out []byte) {
	for len(b) >= 5 {
		n := int(b[3])<<8 | int(b[4])
		out, b = append(out, b[5:5+n]...), b[5+n:]
	}
	return
}

func TestPieces(t *testing.T) {
	b := grab(t, "www.youtube.com")
	h, ok := ParseHello(b)
	if !ok || string(b[h.SNI:h.SNI+h.Len]) != "www.youtube.com" || string(b[h.Sld:h.Sld+h.SldLen]) != "youtube" {
		t.Fatalf("имя не нашлось: %+v", h)
	}
	for _, s := range Methods() {
		m, err := Parse(s.Args)
		if err != nil {
			t.Fatal(s.Name, err)
		}
		ps := m.Pieces(b)
		all := bytes.Join(ps, nil)
		if !bytes.Equal(join(all), b[5:]) {
			t.Errorf("%s: содержимое изменилось", s.Name)
		}
		if len(ps) != len(m.Cuts)+1 {
			t.Errorf("%s: кусков %d", s.Name, len(ps))
		}
		for _, p := range ps {
			if bytes.Contains(p, []byte("www.youtube.com")) && len(m.Cuts) > 0 && s.Args != "cut=1" &&
				s.Args != "cut=1 disorder" && s.Args != "cut=1 oob" {
				t.Errorf("%s: имя осталось целым", s.Name)
			}
		}
	}
	if ps := (Method{Cuts: []string{"1"}}).Pieces([]byte("GET / HTTP/1.1\r\n\r\n")); len(ps) != 1 {
		t.Error("не TLS делить нельзя")
	}
	for _, bad := range []string{"cut=abc", "rec=0", "foo", "delay=x"} {
		if _, err := Parse(bad); err == nil {
			t.Error("принят", bad)
		}
	}
}

func FuzzHello(f *testing.F) {
	f.Add([]byte{0x16, 3, 1, 0, 4, 1, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, s := range Methods() {
			m, _ := Parse(s.Args)
			m.Pieces(b)
		}
	})
}

// TestServer гоняет настоящий TLS через SOCKS5 всеми способами.
func TestServer(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, strings.Repeat("x", 200<<10))
	}))
	defer ts.Close()
	addr := ts.Listener.Addr().String()
	s := &Server{User: "u", Pass: "p",
		Dial: func(ctx context.Context, a string) (*net.TCPConn, error) {
			_, p, _ := net.SplitHostPort(a)
			_, real, _ := net.SplitHostPort(addr)
			if p != "443" {
				t.Error("порт", p)
			}
			c, err := net.Dial("tcp", "127.0.0.1:"+real)
			if err != nil {
				return nil, err
			}
			return c.(*net.TCPConn), nil
		},
		Resolve: func(_ context.Context, h string) ([]string, error) { return []string{"192.0.2.1"}, nil }}
	port, err := s.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	get := func(pass string) error {
		d, _ := proxy.SOCKS5("tcp", net.JoinHostPort("127.0.0.1", itoa(port)), &proxy.Auth{User: "u", Password: pass}, nil)
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Dial: d.Dial,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
		defer c.CloseIdleConnections()
		r, err := c.Get("https://www.youtube.com/")
		if err != nil {
			return err
		}
		defer r.Body.Close()
		if b, err := io.ReadAll(r.Body); err != nil || len(b) != 200<<10 {
			t.Errorf("пришло %d, %v", len(b), err)
		}
		return nil
	}
	if err := get("p"); err != nil {
		t.Error("без обхода:", err)
	}
	if get("чужой") == nil {
		t.Error("пустила без пароля")
	}
	for _, st := range Methods() {
		m, _ := Parse(st.Args)
		s.Set(&m)
		if err := get("p"); err != nil {
			t.Errorf("%s: %v", st.Name, err)
		}
	}
}

func itoa(n int) string { return (&net.TCPAddr{Port: n}).String()[1:] }
