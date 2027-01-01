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
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	"zapret-autopilot/selfup"
	"zapret-autopilot/winsys"
)

func TestMain(m *testing.M) {
	switch strings.ToLower(filepath.Base(os.Args[0])) {
	case "winws2.exe":
		fakeEngine()
	case "cs2.exe", "faceitclient.exe":
		time.Sleep(time.Minute)
		os.Exit(0)
	case "zapretautopilot.exe":
		fakeNew()
	}
	os.Exit(m.Run())
}

// fakeNew играет новую версию автопилота.
func fakeNew() {
	v, mode, _ := strings.Cut(os.Getenv("FAKE_NEW"), " ")
	if len(os.Args) > 1 && os.Args[1] == "selftest" {
		fmt.Println("ZapretAutopilot", v)
		os.Exit(0)
	}
	if free, ok := winsys.OneCopy(); !ok || mode == "crash" {
		os.Exit(1) // прежняя версия не уступила место или новая сломана
	} else if mode == "ok" {
		version = v
		confirm()
		time.Sleep(3 * time.Second)
		free()
	} else {
		time.Sleep(time.Minute) // зависла
	}
	os.Exit(0)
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

// stand готовит мир для целой программы: подставные GitHub, сайты и движок.
type stand struct {
	*lab
	a         *app
	engine    []byte
	ver       string
	published time.Time
}

func newStand(t *testing.T) *stand {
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
	w := &stand{lab: l, engine: engine, ver: "2.0.0", published: time.Now().Add(-72 * time.Hour)}
	zips := map[string][]byte{"2.0.0": archive(t, "2.0.0", engine), "2.0.1": archive(t, "2.0.1", engine)}
	var gh *httptest.Server
	gh = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		ver := w.ver
		if r.URL.Path == "/api" {
			s := sha256.Sum256(zips[ver])
			fmt.Fprintf(rw, `{"tag_name":%q,"published_at":%q,"assets":[{"name":"zapret-discord-youtube-%s.zip","browser_download_url":"%s/dl/%s/zapret-discord-youtube-%s.zip","digest":"sha256:%s"}]}`,
				ver, w.published.UTC().Format(time.RFC3339), ver, gh.URL, ver, ver, hex.EncodeToString(s[:]))
			return
		}
		rw.Write(zips[strings.Split(r.URL.Path, "/")[2]])
	}))
	t.Cleanup(gh.Close)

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
	w.a = a
	return w
}

// wait ждёт, пока f станет правдой.
func (l *lab) wait(t *testing.T, what string, d time.Duration, f func() bool) {
	t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if f() {
			t.Log("получилось:", what)
			return
		}
	}
	t.Fatalf("не дождалась: %s. основная %q, пробная %q", what, l.get("main"), l.get("probe"))
}

func TestWholeProgram(t *testing.T) {
	s := newStand(t)
	l, a, engine := s.lab, s.a, s.engine
	ctx, cancel := context.WithCancel(context.Background())
	fin := make(chan error, 1)
	go func() { fin <- a.work(ctx) }()
	wait := func(what string, d time.Duration, f func() bool) { t.Helper(); l.wait(t, what, d, f) }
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
	s.ver = "2.0.1"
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
	s.published = time.Now()
	try("S_one 2.0.0") // слишком свежая
	if _, err := os.Stat(a.relDir("2.0.1")); err == nil {
		t.Error("свежую версию скачала раньше времени")
	}
	s.published = time.Now().Add(-72 * time.Hour)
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

// Автопилот во время работы находит свою новую версию и уступает ей место.
func TestSelfUpdateWhole(t *testing.T) {
	s := newStand(t)
	a := s.a
	old := rules
	rules = func() pilot.Rules { r := old(); r.FirstUpdate, r.Update = 0, 500*time.Millisecond; return r }
	defer func() { rules = old }()
	startWait = 3 * time.Second

	dir := t.TempDir()
	myPath = filepath.Join(dir, "ZapretAutopilot.exe")
	os.WriteFile(myPath, []byte("прежняя"), 0o755)
	pub, key, _ := ed25519.GenerateKey(nil)
	selfKey = base64.StdEncoding.EncodeToString(pub)
	var mu sync.Mutex
	next, code := "", 404 // сначала репозиторий закрыт
	set := func(v, mode string, c int) {
		os.Setenv("FAKE_NEW", v+" "+mode)
		mu.Lock()
		next, code = v, c
		mu.Unlock()
	}
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	f, _ := z.Create("ZapretAutopilot/ZapretAutopilot.exe")
	f.Write(s.engine)
	z.Close()
	sum := sha256.Sum256(buf.Bytes())
	var gh *httptest.Server
	gh = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		v, c := next, code
		mu.Unlock()
		n := gh.URL + "/dl/v" + v + "/" + selfup.File(v)
		switch {
		case c != 200:
			w.WriteHeader(c)
		case r.URL.Path == "/api":
			fmt.Fprintf(w, `[{"tag_name":"v%s","prerelease":true,"assets":[{"browser_download_url":%q},{"browser_download_url":%q}]}]`, v, n, n+".sig")
		case strings.HasSuffix(r.URL.Path, ".sig"):
			io.WriteString(w, selfup.Sign(key, v, int64(buf.Len()), hex.EncodeToString(sum[:])))
		default:
			w.Write(buf.Bytes())
		}
	}))
	defer gh.Close()
	selfAPI, selfBase = gh.URL+"/api", gh.URL+"/dl/"

	journal := func() string { b, _ := os.ReadFile(filepath.Join(a.root, "autopilot.log")); return string(b) }
	s.set(func(_, act string) bool { return strings.HasPrefix(act, "S_two") })
	free, ok := winsys.OneCopy()
	if !ok {
		t.Fatal("место занято")
	}
	a.free = free
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fin := make(chan error, 1)
	go func() { fin <- a.work(ctx) }()
	s.wait(t, "закрытый репозиторий не мешает работать", 30*time.Second, func() bool {
		return strings.Contains(journal(), "проверить не удалось: GitHub ответил 404") && s.get("main") == "S_two 2.0.0"
	})
	for _, mode := range []string{"crash", "hang"} {
		v := map[string]string{"crash": "0.90", "hang": "0.91"}[mode]
		set(v, mode, 200)
		s.wait(t, "неудачная версия ("+mode+") отменена, обход снова работает", 30*time.Second, func() bool {
			return strings.Contains(journal(), "Автопилот "+v+" не заработал") && s.get("main") == "S_two 2.0.0"
		})
		if b, _ := os.ReadFile(myPath); string(b) != "прежняя" {
			t.Fatal("прежняя программа не вернулась")
		}
	}
	set("0.92", "ok", 200)
	select {
	case err := <-fin:
		if !errors.Is(err, errMoved) {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("новая версия не встала")
	}
	if s.get("main") != "" || s.get("probe") != "" {
		t.Error("движок прежней версии не остановлен")
	}
	if b, _ := os.ReadFile(myPath); !bytes.Equal(b, s.engine) {
		t.Error("новая программа не на месте")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "ZapretAutopilot.old-"+version+".exe")); string(b) != "прежняя" {
		t.Error("прежняя версия не сохранена")
	}
	var st State
	b, _ := os.ReadFile(a.stateFile())
	if json.Unmarshal(b, &st); st.Pilot.Current != "general (S_two)" || st.Version != "2.0.0" {
		t.Errorf("память потеряна: %+v", st)
	}
	time.Sleep(3500 * time.Millisecond) // новая версия закроется сама
}

func quiet() *log.Logger { return log.New(io.Discard, "", 0) }
