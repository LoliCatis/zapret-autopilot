package main

// Проверка всей программы целиком: настоящие процессы, порты, архив и память.
// Вместо winws2.exe подставной файл (этот же тест), вместо сайтов свой сервер.
// Сервер по исходящему порту узнаёт, через какую копию «движка» пришёл запрос.

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"zapret-autopilot/pilot"
	"zapret-autopilot/probe"
	"zapret-autopilot/release"
	"zapret-autopilot/winsys"
)

func TestMain(m *testing.M) {
	switch strings.ToLower(filepath.Base(os.Args[0])) {
	case "winws2.exe":
		fakeEngine()
	case "cs2.exe", "faceitclient.exe":
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func fakeEngine() {
	all := strings.Join(os.Args, " ")
	role := "main"
	if strings.Contains(all, ">= 41000") {
		role = "probe"
	}
	wd, _ := os.Getwd()
	c, err := net.Dial("tcp", os.Getenv("FAKE_CTRL"))
	if err != nil || filepath.Base(wd) != "bin" {
		fmt.Println("подставной движок: нет связи с тестом")
		os.Exit(1)
	}
	fmt.Fprintf(c, "%s %s %s\n", role, regexp.MustCompile(`S_\w+`).FindString(all), filepath.Base(filepath.Dir(wd)))
	io.Copy(io.Discard, c)
	os.Exit(0)
}

type lab struct {
	mu     sync.Mutex
	active map[string]string // main/probe: "стратегия версия"
	works  func(role, active string) bool
	wrong  int // запрос пришёл не с тех портов
}

func (l *lab) get(role string) string               { l.mu.Lock(); defer l.mu.Unlock(); return l.active[role] }
func (l *lab) set(f func(role, active string) bool) { l.mu.Lock(); l.works = f; l.mu.Unlock() }

func (l *lab) ctrl(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				s, _ := bufio.NewReader(c).ReadString('\n')
				role, what, _ := strings.Cut(strings.TrimSpace(s), " ")
				l.mu.Lock()
				if l.active[role] != "" {
					t.Errorf("две копии %s сразу", role)
				}
				l.active[role] = what
				l.mu.Unlock()
				io.Copy(io.Discard, c)
				l.mu.Lock()
				l.active[role] = ""
				l.mu.Unlock()
			}()
		}
	}()
	return ln.Addr().String()
}

func (l *lab) allow(remote string) bool {
	_, p, _ := net.SplitHostPort(remote)
	var n int
	fmt.Sscan(p, &n)
	role := "main"
	if n >= probe.LaneLo && n <= probe.LaneHi {
		role = "probe"
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.active[role] != "" && l.works(role, l.active[role])
}

func (l *lab) site(t *testing.T) *probe.Prober {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"},
		DNSNames:  []string{"www.youtube.com", "redirector.googlevideo.com", "discord.com", "gateway.discord.gg", "store.steampowered.com", "github.com", "ya.ru", "vk.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ErrorLog: nil, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.Host, "gateway"):
			c, b, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer c.Close()
			msg := `{"op":10,"d":{}}`
			b.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n\x81" + string(rune(len(msg))) + msg)
			b.Flush()
		case strings.HasPrefix(r.Host, "www.youtube.com"):
			io.WriteString(w, strings.Repeat("a", 100<<10))
		case strings.HasPrefix(r.Host, "discord.com"):
			io.WriteString(w, "wss://gateway.discord.gg")
		}
	}), TLSConfig: &tls.Config{NextProtos: []string{"h2", "http/1.1"}, GetCertificate: func(c *tls.ClientHelloInfo) (*tls.Certificate, error) {
		switch c.ServerName {
		case "ya.ru", "vk.com", "github.com", "store.steampowered.com":
		default: // «фильтр провайдера»: без рабочей стратегии рвёт рукопожатие
			if !l.allow(c.Conn.RemoteAddr().String()) {
				c.Conn.(*net.TCPConn).SetLinger(0)
				c.Conn.Close()
			}
		}
		return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
	}}}
	srv.ErrorLog = quiet()
	go srv.ServeTLS(ln, "", "")
	t.Cleanup(func() { srv.Close() })
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return &probe.Prober{Roots: pool, Port: port, Timeout: 2 * time.Second, Resolve: func(context.Context, string) ([]string, error) { return []string{"127.0.0.1"}, nil }}
}

func archive(t *testing.T, ver string, engine []byte) []byte {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	add := func(n string, d []byte) {
		w, err := z.Create("zapret-discord-youtube-" + ver + "/" + n)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(d)
	}
	real := os.Getenv("REAL_RELEASE") // файлы драйвера только сверяются, не запускаются
	for _, n := range []string{"service.bat", "bin/WinDivert.dll", "bin/WinDivert64.sys", "bin/cygwin1.dll", "lua/wssize-retry.lua", "lua/wssize-compensate.lua", "lists/list-general.txt"} {
		d, err := os.ReadFile(filepath.Join(real, filepath.FromSlash(n)))
		if err != nil {
			t.Fatal(err)
		}
		add(n, d)
	}
	add("bin/winws2.exe", engine)
	for _, s := range []string{"S_one", "S_two", "S_three"} {
		add("general ("+s+").bat", []byte("@echo off\r\nstart \"x\" /min \"%BIN%winws2.exe\" --wf-tcp-out=443,%GameFilterTCP% %YoutubeWSOptions% ^\r\n\r\n%YoutubeWSProfile% ^\r\n--name=\""+s+" x\" ^\r\n--hostlist=\"%LISTS%list-general.txt\"\r\n"))
	}
	z.Close()
	return b.Bytes()
}

func TestWholeProgram(t *testing.T) {
	if os.Getenv("REAL_RELEASE") == "" {
		t.Skip("REAL_RELEASE не задан")
	}
	os.Setenv("ProgramFiles", t.TempDir())
	rules = func() pilot.Rules {
		r := pilot.DefaultRules()
		r.Tick, r.Check, r.Recheck = 200*time.Millisecond, 300*time.Millisecond, 100*time.Millisecond
		r.Probation, r.Between, r.Tries, r.Cooldown = 400*time.Millisecond, 10*time.Millisecond, 2, time.Second
		return r
	}
	l := &lab{active: map[string]string{}}
	os.Setenv("FAKE_CTRL", l.ctrl(t))
	self, _ := os.Executable()
	engine, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(engine)

	// подставной GitHub
	ver, published := "2.0.0", time.Now().Add(-72*time.Hour)
	zips := map[string][]byte{"2.0.0": archive(t, "2.0.0", engine), "2.0.1": archive(t, "2.0.1", engine)}
	var gh *httptest.Server
	gh = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api" {
			s := sha256.Sum256(zips[ver])
			fmt.Fprintf(w, `{"tag_name":%q,"published_at":%q,"assets":[{"name":"zapret-discord-youtube-%s.zip","browser_download_url":"%s/dl/%s/zapret-discord-youtube-%s.zip","digest":"sha256:%s"}]}`,
				ver, published.UTC().Format(time.RFC3339), ver, gh.URL, ver, ver, hex.EncodeToString(s[:]))
			return
		}
		w.Write(zips[strings.Split(r.URL.Path, "/")[2]])
	}))
	defer gh.Close()

	a, err := open()
	if err != nil {
		t.Fatal(err)
	}
	a.p = l.site(t)
	a.c = &release.Client{HTTP: gh.Client(), API: gh.URL + "/api", Base: gh.URL + "/dl/", Bundle: gh.URL + "/api"}
	a.st.Engines = []string{hex.EncodeToString(h[:])}
	a.st.Games = []string{"cs2.exe"}
	a.w.Games = a.st.Games
	a.eng.Settle = 1500 * time.Millisecond

	l.set(func(_, act string) bool { return strings.HasPrefix(act, "S_two") })
	ctx, cancel := context.WithCancel(context.Background())
	fin := make(chan error, 1)
	go func() { fin <- a.withEngine(ctx, func() error { return a.autopilot(ctx) }) }()

	wait := func(what string, d time.Duration, f func() bool) {
		t.Helper()
		for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if f() {
				t.Log("получилось:", what)
				return
			}
		}
		t.Fatalf("не дождалась: %s. основная %q, пробная %q", what, l.get("main"), l.get("probe"))
	}
	wait("сама поставила релиз и выбрала S_two", 40*time.Second, func() bool { return l.get("main") == "S_two 2.0.0" })

	l.set(func(_, act string) bool { return strings.HasPrefix(act, "S_three") })
	wait("после обрыва перешла на S_three", 40*time.Second, func() bool { return l.get("main") == "S_three 2.0.0" })

	play := func(name string) *exec.Cmd {
		p := filepath.Join(t.TempDir(), name)
		os.WriteFile(p, engine, 0o755)
		c := exec.Command(p)
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		return c
	}
	time.Sleep(time.Second)
	g := play("cs2.exe")
	time.Sleep(2 * time.Second)
	l.set(func(_, act string) bool { return strings.HasPrefix(act, "S_one") })
	for range 60 {
		if l.get("main") != "S_three 2.0.0" || l.get("probe") != "" {
			t.Fatal("тронула связь во время игры")
		}
		time.Sleep(100 * time.Millisecond)
	}
	g.Process.Kill()
	g.Wait()
	wait("после игры перешла на S_one", 40*time.Second, func() bool { return l.get("main") == "S_one 2.0.0" })

	f := play("faceitclient.exe")
	wait("на FACEIT выключилась", 10*time.Second, func() bool { return l.get("main") == "" })
	time.Sleep(2 * time.Second)
	if l.get("main") != "" || l.get("probe") != "" {
		t.Fatal("включилась при открытом FACEIT")
	}
	f.Process.Kill()
	f.Wait()
	wait("после FACEIT вернулась", 20*time.Second, func() bool { return l.get("main") == "S_one 2.0.0" })
	cancel()
	if err := <-fin; err != nil {
		t.Fatal(err)
	}
	if l.get("main") != "" || len(winsys.Others()) != 0 {
		t.Error("после выхода движок остался")
	}

	// обновление: новая версия хуже, потом лучше
	ver = "2.0.1"
	try := func(want string) {
		t.Helper()
		p, err := a.pilot()
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Step(context.Background()); err != nil {
			t.Fatal(err)
		}
		a.update(context.Background(), p)
		// когда подходят все, быстрее может оказаться любая: сверяется конец строки
		if got := l.get("main"); !strings.HasSuffix(got, want) {
			t.Errorf("после обновления работает %q, ждала %q", got, want)
		}
		a.eng.StopMain()
		time.Sleep(200 * time.Millisecond)
	}
	published = time.Now()
	try("S_one 2.0.0") // слишком свежая
	if _, err := os.Stat(a.relDir("2.0.1")); err == nil {
		t.Error("свежую версию скачала раньше времени")
	}
	published = time.Now().Add(-72 * time.Hour)
	l.set(func(_, act string) bool { return strings.HasSuffix(act, "2.0.0") })
	try("S_one 2.0.0")
	if a.st.Rejected["2.0.1"] == "" || a.st.Version != "2.0.0" {
		t.Error("плохая версия не отмечена")
	}
	a.st.Rejected = map[string]string{}
	mine := filepath.Join(a.relDir("2.0.0"), "lists", "list-general-user.txt")
	os.WriteFile(mine, []byte("my.example\r\n"), 0o644)
	l.set(func(string, string) bool { return true })
	try(" 2.0.1")
	if b, _ := os.ReadFile(filepath.Join(a.relDir("2.0.1"), "lists", "list-general-user.txt")); a.st.Version != "2.0.1" || string(b) != "my.example\r\n" {
		t.Errorf("версия %s, личный список %q", a.st.Version, b)
	}

	// память переживает перезапуск
	a.logf.Close()
	b, err := open()
	if err != nil {
		t.Fatal(err)
	}
	defer b.logf.Close()
	if b.st.Version != "2.0.1" || b.st.Pilot.Current == "" || b.st.Pilot.Current != a.st.Pilot.Current {
		t.Errorf("память: %s %s", b.st.Version, b.st.Pilot.Current)
	}
}

func quiet() *log.Logger { return log.New(io.Discard, "", 0) }
