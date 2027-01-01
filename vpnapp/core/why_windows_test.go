package core

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zapret-autopilot/probe"
	"zapretvpn/netif"
)

// TestWhy разбирает, что именно рвёт соединение с видеоузлом.
func TestWhy(t *testing.T) {
	if os.Getenv("ZV_WHY") == "" {
		t.Skip()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	c := &Core{Dir: t.TempDir(), HTTP: http.DefaultClient, wake: make(chan struct{}, 1)}
	c.logf, _ = os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	card, err := netif.Find()
	if err != nil {
		t.Fatal(err)
	}
	x, err := c.tools(ctx, card, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer x.close()
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{Control: card.Control}).DialContext(ctx, n, "8.8.8.8:53")
	}}
	node := ""
	res := func(ctx context.Context, h string) ([]string, error) {
		ss, err := r.LookupHost(ctx, h)
		if strings.Contains(h, "googlevideo") {
			node = h + " " + strings.Join(ss, ",")
		}
		return ss, err
	}
	s := x.list[0]
	t.Logf("%s", s.Args)
	const was = "multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero"
	if !strings.Contains(s.Args, was) {
		t.Fatal("нет ожидаемого метода")
	}
	for _, v := range [][2]string{{"как есть", was}, {"без наложения", "multisplit:pos=1"}, {"по имени", "multisplit:pos=midsld"}, {"ничего не делать", "pass"}, {"наложение 1", "multisplit:pos=2:seqovl=1"}} {
		y := s
		y.Args = "--debug=1 " + strings.Replace(s.Args, was, v[1], 1)
		for _, fresh := range []bool{true, false} {
			p := &probe.Prober{Resolve: res, Control: card.Control}
			if !fresh { // имя узла со страницы
				p.One(ctx, probe.YTWeb, false)
			}
			if err := x.eng.StartMain(y); err != nil {
				t.Logf("%s: не запустился: %v", v[0], err)
				break
			}
			k := p.One(ctx, probe.YTVideo, false)
			w := p.One(ctx, probe.YTWeb, false)
			t.Logf("%s | узел %s | видео %v %s | сайт %v %s", v[0], node, k.OK, k.Detail, w.OK, w.Detail)
			x.eng.StopMain()
			if v[0] == "как есть" {
				ms, _ := filepath.Glob(filepath.Join(c.Dir, "*.log"))
				for _, m := range ms {
					b, _ := os.ReadFile(m)
					ls := strings.Split(string(b), "\n")
					if len(ls) > 110 {
						ls = ls[len(ls)-110:]
					}
					if !fresh {
						t.Logf("%s\n%.9000s", m, strings.Join(ls, "\n"))
					}
				}
			}
		}
		// И то же без движка, сразу после: вдруг узел просто запомнил адрес.
		p := &probe.Prober{Resolve: res, Control: card.Control}
		p.One(ctx, probe.YTWeb, false)
		k := p.One(ctx, probe.YTVideo, false)
		t.Logf("   без движка | узел %s | видео %v %s", node, k.OK, k.Detail)
	}
}
