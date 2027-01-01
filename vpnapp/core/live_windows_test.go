package core

import (
	"context"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"zapret-autopilot/winsys"

	"zapretvpn/netif"
)

// TestLive запускает настоящий запрет с нашим ограничением на одну карту.
// Нужны права администратора и интернет: ZV_LIVE=1 go test ./core -run TestLive
func TestLive(t *testing.T) {
	if os.Getenv("ZV_LIVE") == "" {
		t.Skip("нет ZV_LIVE")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	c := &Core{Dir: t.TempDir(), HTTP: http.DefaultClient, wake: make(chan struct{}, 1)}
	c.logf, _ = os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	card, err := netif.Find()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("карта %+v", card)
	x, err := c.tools(ctx, card, []string{"192.0.2.1", "2001:db8::1"})
	if err != nil {
		t.Fatal(err)
	}
	defer x.close()
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Control: card.Control}).DialContext(ctx, network, "8.8.8.8:53")
	}}
	x.p.Resolve = func(ctx context.Context, h string) ([]string, error) { return r.LookupHost(ctx, h) }
	t.Logf("методов %d", len(x.list))
	// Первый проход узнаёт со страницы YouTube имя настоящего видеоузла, и
	// дальше проверяется уже он. Сравнивать можно только со вторым проходом.
	x.p.Full(ctx, false, false)
	free := x.p.Full(ctx, false, false)
	base := len(free.Failed(nil))
	for n, r := range free {
		if !r.OK {
			t.Logf("без запрета не открылось %s (%s)", n, r.Detail)
		}
	}
	// Для сравнения: тот же первый метод без ограничения на одну карту.
	e := x.eng.(*winsys.Engine)
	was := e.Only
	e.Only = ""
	if err := e.StartMain(x.list[0]); err != nil {
		t.Errorf("без ограничения: %v", err)
	}
	plain := x.p.Full(ctx, false, false).Failed(nil)
	t.Logf("без ограничения не открылось %v", plain)
	e.StopMain()
	e.Only = was
	works := 0
	for _, s := range x.list {
		if err := x.eng.StartMain(s); err != nil {
			t.Errorf("%s: %v", s.Name, err)
			continue
		}
		rep := x.p.Full(ctx, false, false)
		if !x.eng.MainAlive() {
			t.Errorf("%s: winws2 закрылся", s.Name)
		}
		bad := rep.Failed(nil)
		for _, n := range bad {
			t.Logf("%s: не открылось %s (%s)", s.Name, n, rep[n].Detail)
		}
		if len(bad) <= base {
			works++
		}
		if s.Name == x.list[0].Name && len(bad) > len(plain) {
			t.Errorf("ограничение на карту портит метод: %v, без него %v", bad, plain)
		}
		if err := x.eng.StopMain(); err != nil {
			t.Error(err)
		}
	}
	t.Logf("годных методов: %d из %d", works, len(x.list))
	if works == 0 {
		t.Error("с запретом не открывается ничего")
	}
}
