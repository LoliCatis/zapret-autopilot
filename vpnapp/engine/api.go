package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// API это управление запущенным движком: местный адрес и случайный пароль.
type API struct {
	Addr, Secret string
	HC           http.Client
}

func NewAPI(addr, secret string) *API {
	// Без системного прокси: управление всегда на этом же компьютере.
	return &API{Addr: addr, Secret: secret, HC: http.Client{Transport: &http.Transport{Proxy: nil}}}
}

func (a *API) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+a.Addr+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.Secret)
	req.Header.Set("Content-Type", "application/json")
	res, err := a.HC.Do(req)
	if err != nil {
		return errors.New("движок VPN не отвечает")
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 32<<20))
	if err != nil {
		return err
	}
	if res.StatusCode >= 300 {
		var e struct{ Message string }
		json.Unmarshal(b, &e)
		return fmt.Errorf("движок VPN: %s (%d)", e.Message, res.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

// Wait ждёт, пока движок запустится.
func (a *API) Wait(ctx context.Context, d time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	for {
		err := a.do(ctx, http.MethodGet, "/version", nil, nil)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(150 * time.Millisecond):
		}
	}
}

// Apply отдаёт движку настройки прямо в память.
func (a *API) Apply(ctx context.Context, cfg []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return a.do(ctx, http.MethodPut, "/configs?force=true", map[string]string{"payload": string(cfg)}, nil)
}

// TunUp: туннель и правда включён. Ошибку туннеля движок пишет только в журнал.
func (a *API) TunUp(ctx context.Context) (bool, error) {
	var c struct {
		Tun struct {
			Enable bool `json:"enable"`
		} `json:"tun"`
	}
	err := a.do(ctx, http.MethodGet, "/configs", nil, &c)
	return c.Tun.Enable, err
}

// Select выбирает сервер.
func (a *API) Select(ctx context.Context, name string) error {
	return a.do(ctx, http.MethodPut, "/proxies/"+Group, map[string]string{"name": name}, nil)
}

// Delay проверяет интернет через сервер и отдаёт задержку в миллисекундах.
func (a *API) Delay(ctx context.Context, name string) (int, error) {
	var d struct{ Delay int }
	q := url.Values{"url": {TestURL}, "timeout": {"6000"}, "expected": {"204"}}
	if err := a.do(ctx, http.MethodGet, "/proxies/"+url.PathEscape(name)+"/delay?"+q.Encode(), nil, &d); err != nil {
		return 0, err
	}
	return d.Delay, nil
}

// Now говорит, какой сервер сейчас выбран в группе.
func (a *API) Now(ctx context.Context, group string) string {
	var g struct{ Now string }
	a.do(ctx, http.MethodGet, "/proxies/"+group, nil, &g)
	return g.Now
}

// Traffic это кто сейчас куда идёт.
type Traffic struct {
	Up, Down int64           // всего байт
	Apps     map[string]Path // программа и её дорога
}

// Path: сколько соединений программы идёт через VPN, через запрет и напрямую.
type Path struct{ VPN, Zapret, Direct int }

func (a *API) Traffic(ctx context.Context) (Traffic, error) {
	var c struct {
		UploadTotal, DownloadTotal int64
		Connections                []struct {
			Metadata struct{ Process, ProcessPath string }
			Chains   []string
		}
	}
	if err := a.do(ctx, http.MethodGet, "/connections", nil, &c); err != nil {
		return Traffic{}, err
	}
	t := Traffic{Up: c.UploadTotal, Down: c.DownloadTotal, Apps: map[string]Path{}}
	for _, x := range c.Connections {
		n := appName(x.Metadata.Process, x.Metadata.ProcessPath)
		if n == "" || len(x.Chains) == 0 {
			continue
		}
		p := t.Apps[n]
		switch last := x.Chains[len(x.Chains)-1]; {
		case last == Group:
			p.VPN++
		case last == zapret:
			p.Zapret++
		case last == "DIRECT":
			p.Direct++
		}
		t.Apps[n] = p
	}
	return t, nil
}

// appName: на Маке у программы много помощников, показываем саму программу.
func appName(proc, path string) string {
	if i := strings.Index(path, ".app/"); i > 0 {
		s := path[:i]
		return s[strings.LastIndex(s, "/")+1:]
	}
	return proc
}

// Resolve ищет настоящий адрес сайта через DNS сети, а не выдуманный.
func (a *API) Resolve(ctx context.Context, host string) ([]string, error) {
	var r struct {
		Answer []struct {
			Type int
			Data string
		}
	}
	if err := a.do(ctx, http.MethodGet, "/dns/query?type=A&name="+url.QueryEscape(host), nil, &r); err != nil {
		return nil, err
	}
	var out []string
	for _, x := range r.Answer {
		if ip, err := netip.ParseAddr(x.Data); err == nil && x.Type == 1 {
			out = append(out, ip.String())
		}
	}
	if len(out) == 0 {
		return nil, &net.DNSError{Err: "нет ответа", Name: host, IsNotFound: true}
	}
	return out, nil
}
