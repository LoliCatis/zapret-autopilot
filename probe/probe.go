// Package probe проверяет, открываются ли сайты на самом деле: рукопожатие
// как у Chrome, загрузка страницы, QUIC, первый ответ сервера Discord.
package probe

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// Отдельные исходящие порты для пробной копии движка.
const (
	LaneLo = 41000
	LaneHi = 41999
)

// Имена проверок.
const (
	YTWeb   = "YouTube, сайт"
	YTVideo = "YouTube, видеоузел"
	DCApi   = "Discord, сайт"
	DCGate  = "Discord, чат"
	YTQuic  = "YouTube по QUIC"
	YTSpeed = "Скорость видео"
	Steam   = "Steam"
	GitHub  = "GitHub"
)

// Required это проверки, без которых стратегия не годится.
var Required = []string{YTWeb, YTVideo, DCApi, DCGate}

// Regular это сайты, которые открываются и без обхода. Стратегия не должна их ломать.
var Regular = []string{Steam, GitHub}

const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"

// Check это итог одной проверки.
type Check struct {
	OK     bool
	Ms     int64
	KBps   int64  // только для скорости, 0 значит не измерено
	Detail string // почему не вышло
}

// Report это итоги по именам.
type Report map[string]Check

// Pass говорит, что прошли все обязательные проверки и не сломались обычные
// сайты, которые открывались в base.
func (r Report) Pass(base Report) bool { return len(r.Failed(base)) == 0 }

// Failed перечисляет, что не прошло из важного.
func (r Report) Failed(base Report) (bad []string) {
	for _, n := range Required {
		if !r[n].OK {
			bad = append(bad, n)
		}
	}
	for _, n := range Regular {
		if base[n].OK && !r[n].OK {
			bad = append(bad, n)
		}
	}
	return
}

// Prober ходит в сеть. Нулевые поля берут обычные значения.
type Prober struct {
	Roots   *x509.CertPool                                           // nil: системные
	Resolve func(ctx context.Context, host string) ([]string, error) // nil: системный DNS
	Port    string                                                   // nil: 443
	Timeout time.Duration                                            // 0: 6 секунд

	mu   sync.Mutex
	ips  map[string]ipEntry
	node string
	next atomic.Uint32
}

type ipEntry struct {
	ip string
	at time.Time
}

func (p *Prober) timeout() time.Duration {
	if p.Timeout > 0 {
		return p.Timeout
	}
	return 6 * time.Second
}

func (p *Prober) port() string {
	if p.Port != "" {
		return p.Port
	}
	return "443"
}

// ip запоминает адрес на 10 минут, чтобы все стратегии сравнивались на одном сервере.
func (p *Prober) ip(ctx context.Context, host string) (string, error) {
	p.mu.Lock()
	e, ok := p.ips[host]
	p.mu.Unlock()
	if ok && time.Since(e.at) < 10*time.Minute {
		return e.ip, nil
	}
	look := p.Resolve
	if look == nil {
		look = func(ctx context.Context, h string) ([]string, error) {
			as, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", h)
			var out []string
			for _, a := range as {
				if a.IsPrivate() || a.IsLoopback() || a.IsUnspecified() {
					return nil, errors.New("DNS отдаёт ложный адрес, включи безопасный DNS")
				}
				out = append(out, a.String())
			}
			return out, err
		}
	}
	as, err := look(ctx, host)
	if err != nil || len(as) == 0 {
		return "", fmt.Errorf("DNS не нашёл адрес: %w", err)
	}
	p.mu.Lock()
	if p.ips == nil {
		p.ips = map[string]ipEntry{}
	}
	p.ips[host] = ipEntry{as[0], time.Now()}
	p.mu.Unlock()
	return as[0], nil
}

func (p *Prober) lanePort() int {
	return LaneLo + int(p.next.Add(1)-1)%(LaneHi-LaneLo+1)
}

func inLane(a net.Addr) bool {
	t, ok := a.(*net.TCPAddr)
	return ok && t.Port >= LaneLo && t.Port <= LaneHi
}

func portBusy(err error) bool {
	// 10048 адрес занят, 10013 порт зарезервирован Windows.
	return errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, syscall.EACCES) ||
		errors.Is(err, syscall.Errno(10048)) || errors.Is(err, syscall.Errno(10013))
}

// dial соединяется с host. lane: с отдельных портов.
func (p *Prober) dial(ctx context.Context, host string, lane bool) (net.Conn, error) {
	ip, err := p.ip(ctx, host)
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(ip, p.port())
	if !lane {
		for {
			c, err := (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
			if err != nil || !inLane(c.LocalAddr()) {
				return c, err
			}
			c.Close() // Windows сама выдала отдельный порт, он ответил бы не за ту копию
		}
	}
	for range 40 {
		d := net.Dialer{LocalAddr: &net.TCPAddr{Port: p.lanePort()}}
		var c net.Conn
		if c, err = d.DialContext(ctx, "tcp4", addr); err == nil || !portBusy(err) {
			return c, err
		}
	}
	return nil, fmt.Errorf("нет свободного отдельного порта: %w", err)
}

// chrome делает рукопожатие как Chrome. h1: просить только HTTP/1.1.
func (p *Prober) chrome(ctx context.Context, c net.Conn, sni string, h1, insecure bool) (*utls.UConn, error) {
	cfg := &utls.Config{ServerName: sni, RootCAs: p.Roots, InsecureSkipVerify: insecure}
	u := utls.UClient(c, cfg, utls.HelloCustom)
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_133)
	if err != nil {
		return nil, err
	}
	if h1 {
		for _, e := range spec.Extensions {
			switch x := e.(type) {
			case *utls.ALPNExtension:
				x.AlpnProtocols = []string{"http/1.1"}
			case *utls.ApplicationSettingsExtensionNew:
				x.SupportedProtocols = []string{"http/1.1"}
			case *utls.ApplicationSettingsExtension:
				x.SupportedProtocols = []string{"http/1.1"}
			}
		}
	}
	if err := u.ApplyPreset(&spec); err != nil {
		return nil, err
	}
	return u, u.HandshakeContext(ctx)
}

type page struct {
	status int
	n      int64
	body   []byte
	dur    time.Duration
}

// get качает url до max байт.
func (p *Prober) get(ctx context.Context, raw string, lane bool, max int64) (page, error) {
	ctx, cancel := context.WithTimeout(ctx, p.timeout())
	defer cancel()
	start := time.Now()
	u, err := url.Parse(raw)
	if err != nil {
		return page{}, err
	}
	c, err := p.dial(ctx, u.Hostname(), lane)
	if err != nil {
		return page{}, err
	}
	defer c.Close()
	dl, _ := ctx.Deadline()
	c.SetDeadline(dl)
	t, err := p.chrome(ctx, c, u.Hostname(), false, false)
	if err != nil {
		return page{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return page{}, err
	}
	req.Header.Set("User-Agent", chromeUA)
	req.Header.Set("Accept-Language", "ru,en;q=0.8")
	var res *http.Response
	if t.ConnectionState().NegotiatedProtocol == "h2" {
		cc, err := (&http2.Transport{DisableCompression: true}).NewClientConn(t)
		if err != nil {
			return page{}, err
		}
		res, err = cc.RoundTrip(req)
		if err != nil {
			return page{}, err
		}
	} else {
		if err := req.Write(t); err != nil {
			return page{}, err
		}
		if res, err = http.ReadResponse(bufio.NewReader(t), req); err != nil {
			return page{}, err
		}
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, max))
	return page{res.StatusCode, int64(len(b)), b, time.Since(start)}, err
}

func explain(err error) string {
	var ne net.Error
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "не ответил вовремя"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.Errno(10054)):
		return "соединение оборвали"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "соединение закрыли на середине"
	}
	s := err.Error()
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

func result(start time.Time, err error) Check {
	return Check{OK: err == nil, Ms: time.Since(start).Milliseconds(), Detail: explain(err)}
}

var nodeRe = regexp.MustCompile(`rr\d+---sn-[a-z0-9-]+\.googlevideo\.com`)

// Блокировка «16-20 КБ» обрывает загрузку в этом месте, поэтому просим больше.
const minPage = 64 << 10

func (p *Prober) ytWeb(ctx context.Context, lane bool) error {
	g, err := p.get(ctx, "https://www.youtube.com/watch?v=jNQXAC9IVRw", lane, 2<<20)
	if err != nil && g.n < minPage {
		return err
	}
	if g.status >= 300 && g.status < 400 {
		return nil // другой адрес, но ответил настоящий сервер
	}
	if g.status != 200 {
		return fmt.Errorf("ответ %d", g.status)
	}
	if g.n < minPage {
		return fmt.Errorf("пришло только %d КБ", g.n>>10)
	}
	if n := nodeRe.Find(g.body); n != nil {
		p.mu.Lock()
		p.node = string(n)
		p.mu.Unlock()
	}
	return nil
}

func (p *Prober) ytVideo(ctx context.Context, lane bool) error {
	p.mu.Lock()
	host := p.node
	p.mu.Unlock()
	if host == "" {
		host = "redirector.googlevideo.com"
	}
	_, err := p.get(ctx, "https://"+host+"/generate_204", lane, 1<<10)
	return err
}

func (p *Prober) dcAPI(ctx context.Context, lane bool) error {
	g, err := p.get(ctx, "https://discord.com/api/v10/gateway", lane, 4<<10)
	if err == nil && !strings.Contains(string(g.body), "gateway.discord.gg") {
		return fmt.Errorf("ответ %d", g.status)
	}
	return err
}

// dcGate открывает настоящий канал чата и ждёт первое сообщение сервера.
// Аккаунт для этого не нужен.
func (p *Prober) dcGate(ctx context.Context, lane bool) error {
	const host = "gateway.discord.gg"
	ctx, cancel := context.WithTimeout(ctx, p.timeout())
	defer cancel()
	c, err := p.dial(ctx, host, lane)
	if err != nil {
		return err
	}
	defer c.Close()
	dl, _ := ctx.Deadline()
	c.SetDeadline(dl)
	t, err := p.chrome(ctx, c, host, true, false)
	if err != nil {
		return err
	}
	key := make([]byte, 16)
	rand.Read(key)
	fmt.Fprintf(t, "GET /?v=10&encoding=json HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n\r\n",
		host, chromeUA, base64.StdEncoding.EncodeToString(key))
	br := bufio.NewReader(t)
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusSwitchingProtocols {
		return fmt.Errorf("ответ %d", res.StatusCode)
	}
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return err
	}
	n := int(hdr[1] & 0x7f)
	if n == 126 {
		var l [2]byte
		if _, err := io.ReadFull(br, l[:]); err != nil {
			return err
		}
		n = int(l[0])<<8 | int(l[1])
	}
	if n == 127 {
		return errors.New("непонятный ответ")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(br, b); err != nil {
		return err
	}
	if !strings.Contains(string(b), `"op":10`) {
		return errors.New("сервер ответил не так, как ждали")
	}
	return nil
}

func (p *Prober) quic(ctx context.Context, lane bool) error {
	const host = "www.youtube.com"
	ctx, cancel := context.WithTimeout(ctx, p.timeout())
	defer cancel()
	ip, err := p.ip(ctx, host)
	if err != nil {
		return err
	}
	addr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(ip, p.port()))
	if err != nil {
		return err
	}
	var pc *net.UDPConn
	for range 40 {
		la := &net.UDPAddr{}
		if lane {
			la.Port = p.lanePort()
		}
		if pc, err = net.ListenUDP("udp4", la); err == nil || !portBusy(err) {
			break
		}
	}
	if err != nil {
		return err
	}
	defer pc.Close()
	qt := &quic.Transport{Conn: pc}
	defer qt.Close()
	rt := &http3.Transport{
		TLSClientConfig: &tls.Config{ServerName: host, RootCAs: p.Roots},
		Dial: func(ctx context.Context, _ string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
			return qt.DialEarly(ctx, addr, tc, qc)
		},
	}
	defer rt.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/generate_204", nil)
	if err != nil {
		return err
	}
	res, err := rt.RoundTrip(req)
	if err != nil {
		return err
	}
	return res.Body.Close()
}

// speed меряет загрузку под именем googlevideo.com. Приём старый и держится на
// том, что Google отдаёт открытый файл по этому имени. Не вышло, значит
// «не измерено», на годность стратегии это не влияет.
func (p *Prober) speed(ctx context.Context, lane bool) (kbps int64) {
	const sni, front = "test.googlevideo.com", "google.com"
	const file = "/v2/cimg/android/blobs/sha256:6fd8bdac3da660bde7bd0b6f2b6a46e1b686afb74b9a4614def32532b73f5eaa"
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := p.dial(ctx, front, lane)
	if err != nil {
		return 0
	}
	defer c.Close()
	dl, _ := ctx.Deadline()
	c.SetDeadline(dl)
	// Сертификат тут не проверяется: имя заведомо чужое, а скачанное сразу выбрасывается.
	t, err := p.chrome(ctx, c, sni, true, true)
	if err != nil {
		return 0
	}
	fmt.Fprintf(t, "GET %s HTTP/1.1\r\nHost: mirror.gcr.io\r\nUser-Agent: %s\r\nRange: bytes=0-6291455\r\nConnection: close\r\n\r\n", file, chromeUA)
	res, err := http.ReadResponse(bufio.NewReader(t), nil)
	if err != nil || (res.StatusCode != 200 && res.StatusCode != 206) {
		return 0
	}
	start := time.Now()
	n, _ := io.Copy(io.Discard, io.LimitReader(res.Body, 6<<20))
	if n < 256<<10 && time.Since(start) < 5*time.Second {
		return 0
	}
	return int64(float64(n>>10) / max(time.Since(start).Seconds(), 0.001))
}

func (p *Prober) reach(ctx context.Context, raw string, lane bool) error {
	_, err := p.get(ctx, raw, lane, 32<<10)
	return err
}

// One делает одну обязательную проверку.
func (p *Prober) One(ctx context.Context, name string, lane bool) Check {
	start := time.Now()
	var err error
	switch name {
	case YTWeb:
		err = p.ytWeb(ctx, lane)
	case YTVideo:
		err = p.ytVideo(ctx, lane)
	case DCApi:
		err = p.dcAPI(ctx, lane)
	case DCGate:
		err = p.dcGate(ctx, lane)
	case YTQuic:
		err = p.quic(ctx, lane)
	case Steam:
		err = p.reach(ctx, "https://store.steampowered.com/", lane)
	case GitHub:
		err = p.reach(ctx, "https://github.com/", lane)
	default:
		err = fmt.Errorf("нет проверки %q", name)
	}
	return result(start, err)
}

// Full делает все проверки. withSpeed добавляет замер скорости.
func (p *Prober) Full(ctx context.Context, lane, withSpeed bool) Report {
	r := Report{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	run := func(names ...string) {
		for _, n := range names {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c := p.One(ctx, n, lane)
				mu.Lock()
				r[n] = c
				mu.Unlock()
			}()
		}
		wg.Wait()
	}
	// Сайт YouTube первым: из него берётся имя настоящего видеоузла.
	run(YTWeb, DCApi, Steam, GitHub)
	run(YTVideo, DCGate, YTQuic)
	if withSpeed {
		k := p.speed(ctx, lane)
		r[YTSpeed] = Check{OK: k > 0, KBps: k}
	}
	return r
}

// Online проверяет российские сайты: жив ли интернет вообще.
func (p *Prober) Online(ctx context.Context) bool {
	for _, u := range []string{"https://ya.ru/", "https://vk.com/"} {
		if p.reach(ctx, u, false) == nil {
			return true
		}
	}
	return false
}
