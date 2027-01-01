// Package split это запрет для Мака. Драйвера вроде WinDivert там нет, поэтому
// программа сама открывает соединение и делит первый пакет с именем сайта так,
// чтобы фильтр провайдера не собрал имя целиком. Работает только для TCP.
package split

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Method это один способ.
type Method struct {
	Records  []string // где делить запись TLS на две
	Cuts     []string // где делить поток на пакеты
	Disorder bool     // первый кусок не доходит с первого раза и приходит вторым
	OOB      bool     // между кусками лишний срочный байт
	Delay    time.Duration
}

// Parse читает способ из строки вида «rec=midsld cut=1,sni+1 disorder oob delay=50».
func Parse(s string) (m Method, err error) {
	for _, f := range strings.Fields(s) {
		k, v, _ := strings.Cut(f, "=")
		switch k {
		case "rec":
			m.Records = strings.Split(v, ",")
		case "cut":
			m.Cuts = strings.Split(v, ",")
		case "disorder":
			m.Disorder = true
		case "oob":
			m.OOB = true
		case "delay":
			n, e := strconv.Atoi(v)
			if e != nil || n < 0 || n > 1000 {
				return m, fmt.Errorf("странная задержка %q", v)
			}
			m.Delay = time.Duration(n) * time.Millisecond
		default:
			return m, fmt.Errorf("незнакомый способ %q", f)
		}
	}
	for _, p := range append(append([]string{}, m.Records...), m.Cuts...) {
		if _, ok := place(p, Hello{SNI: 10, Len: 11, Sld: 14, SldLen: 4, End: 100}); !ok {
			return m, fmt.Errorf("незнакомое место %q", p)
		}
	}
	return m, nil
}

// Hello это разобранный первый пакет.
type Hello struct {
	End         int // длина записи вместе с заголовком
	SNI, Len    int // где начинается имя сайта и его длина; 0: имени нет
	Sld, SldLen int // главная часть имени: youtube в www.youtube.com
}

// place переводит название места в номер байта.
func place(p string, h Hello) (int, bool) {
	base, add, sign := p, 0, 1
	if i := strings.IndexAny(p, "+-"); i > 0 {
		if p[i] == '-' {
			sign = -1
		}
		n, err := strconv.Atoi(p[i+1:])
		if err != nil {
			return 0, false
		}
		base, add = p[:i], n*sign
	}
	if n, err := strconv.Atoi(base); err == nil {
		return n + add, n > 0
	}
	if h.SNI == 0 {
		switch base {
		case "sni", "midsld", "sld", "endsni":
			return -1, true // имени нет, делить негде
		}
		return 0, false
	}
	switch base {
	case "sni":
		return h.SNI + add, true
	case "endsni":
		return h.SNI + h.Len + add, true
	case "sld":
		return h.Sld + add, true
	case "midsld":
		return h.Sld + h.SldLen/2 + add, true
	}
	return 0, false
}

// ParseHello ищет имя сайта в первой записи TLS.
func ParseHello(b []byte) (h Hello, ok bool) {
	if len(b) < 9 || b[0] != 0x16 || b[1] != 3 || b[5] != 1 {
		return
	}
	h.End = 5 + int(b[3])<<8 + int(b[4])
	if h.End > len(b) {
		return h, false
	}
	b = b[:h.End]
	p := 9 + 2 + 32            // версия и случайное число
	skip := func(n int) bool { // поле с длиной из n байт
		if p+n > len(b) {
			return false
		}
		l := 0
		for i := range n {
			l = l<<8 | int(b[p+i])
		}
		p += n + l
		return p <= len(b)
	}
	if !skip(1) || !skip(2) || !skip(1) || p+2 > len(b) {
		return h, true
	}
	p += 2
	for p+4 <= len(b) {
		typ, l := int(b[p])<<8|int(b[p+1]), int(b[p+2])<<8|int(b[p+3])
		if p += 4; p+l > len(b) {
			break
		}
		if typ == 0 && l > 5 {
			n := int(b[p+3])<<8 | int(b[p+4])
			if 5+n <= l && n > 0 {
				h.SNI, h.Len = p+5, n
				h.Sld, h.SldLen = sld(string(b[h.SNI : h.SNI+n]))
				h.Sld += h.SNI
			}
			break
		}
		p += l
	}
	return h, true
}

func sld(host string) (at, n int) {
	last := strings.LastIndexByte(host, '.')
	if last < 0 {
		return 0, len(host)
	}
	prev := strings.LastIndexByte(host[:last], '.')
	return prev + 1, last - prev - 1
}

// places отдаёт места по порядку, без повторов и только внутри (lo, hi).
func places(ps []string, h Hello, lo, hi int) (out []int) {
	seen := map[int]bool{}
	for _, p := range ps {
		if n, ok := place(p, h); ok && n > lo && n < hi && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Ints(out)
	return
}

// Pieces делит первый пакет на куски, которые надо отправить по очереди.
func (m Method) Pieces(b []byte) [][]byte {
	h, ok := ParseHello(b)
	if !ok {
		return [][]byte{b}
	}
	recs := places(m.Records, h, 5, h.End)
	cuts := places(m.Cuts, h, 0, h.End)
	data := b
	if len(recs) > 0 { // каждая часть записи получает свой заголовок
		data = make([]byte, 0, len(b)+5*len(recs))
		from := 5
		for _, to := range append(append([]int{}, recs...), h.End) {
			n := to - from
			data = append(data, b[0], b[1], b[2], byte(n>>8), byte(n))
			data = append(data, b[from:to]...)
			from = to
		}
		data = append(data, b[h.End:]...)
	}
	var out [][]byte
	from := 0
	for _, c := range cuts {
		at := c
		for _, r := range recs { // заголовки, вставленные раньше, сдвигают место
			if r < c {
				at += 5
			}
		}
		out = append(out, data[from:at])
		from = at
	}
	return append(out, data[from:])
}

// Send отправляет первый пакет этим способом.
func (m Method) Send(c *net.TCPConn, b []byte) error {
	ps := m.Pieces(b)
	for i, p := range ps {
		last := i == len(ps)-1
		var err error
		switch {
		case i == 0 && !last && m.Disorder:
			err = sendLost(c, p)
		case i == 0 && !last && m.OOB:
			err = sendOOB(c, p)
		default:
			_, err = c.Write(p)
		}
		if err != nil {
			return err
		}
		if !last && m.Delay > 0 {
			time.Sleep(m.Delay)
		}
	}
	return nil
}

// Dialer открывает соединения мимо VPN.
type Dialer func(ctx context.Context, addr string) (*net.TCPConn, error)

// Conn применяет способ к первому пакету, который пишет программа.
type Conn struct {
	*net.TCPConn
	m   Method
	mu  sync.Mutex
	buf []byte
	off bool // первый пакет уже ушёл
}

func NewConn(c *net.TCPConn, m Method) *Conn { return &Conn{TCPConn: c, m: m} }

// maxHello: с постквантовыми ключами первый пакет бывает около 2 КБ.
const maxHello = 16<<10 + 5

func (c *Conn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.off {
		return c.TCPConn.Write(b)
	}
	c.buf = append(c.buf, b...)
	if !whole(c.buf) {
		return len(b), nil // запись пришла не целиком, ждём остальное
	}
	c.off = true
	if err := c.m.Send(c.TCPConn, c.buf); err != nil {
		return 0, err
	}
	c.buf = nil
	return len(b), nil
}

// flush отправляет накопленное как есть: программа ждёт ответа, значит это не TLS.
func (c *Conn) flush() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.off || len(c.buf) == 0 {
		return nil
	}
	c.off = true
	_, err := c.TCPConn.Write(c.buf)
	c.buf = nil
	return err
}

// ReadFrom не даёт io.Copy обойти Write.
func (c *Conn) ReadFrom(r io.Reader) (int64, error) { return io.Copy(struct{ io.Writer }{c}, r) }

func whole(b []byte) bool {
	if b[0] != 0x16 {
		return true
	}
	if len(b) < 5 {
		return false
	}
	n := 5 + int(b[3])<<8 + int(b[4])
	return n > maxHello || len(b) >= n
}

// ---------- местный SOCKS5 для движка ----------

// Server принимает соединения от движка VPN и ведёт их через выбранный способ.
type Server struct {
	User, Pass string
	Dial       Dialer
	Resolve    func(ctx context.Context, host string) ([]string, error)

	mu sync.Mutex
	m  *Method
	l  net.Listener
}

// Set меняет способ. nil: соединять без обхода. Открытые соединения не рвутся.
func (s *Server) Set(m *Method) { s.mu.Lock(); s.m = m; s.mu.Unlock() }

// Active: обход включён.
func (s *Server) Active() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.m != nil }

func (s *Server) method() Method {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		return Method{}
	}
	return *s.m
}

// Open начинает слушать на этом компьютере и отдаёт порт.
func (s *Server) Open() (int, error) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	s.l = l
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func (s *Server) Close() {
	if s.l != nil {
		s.l.Close()
	}
}

func (s *Server) serve(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	host, port, err := s.hello(c)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	up, err := s.connect(ctx, host, port)
	if err != nil {
		c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	sc := NewConn(up, s.method())
	done := make(chan struct{})
	go func() {
		io.Copy(c, sc)
		c.(*net.TCPConn).CloseWrite()
		close(done)
	}()
	io.Copy(sc, c)
	sc.flush()
	up.CloseWrite()
	<-done
}

func (s *Server) connect(ctx context.Context, host, port string) (c *net.TCPConn, err error) {
	ips := []string{host}
	if net.ParseIP(host) == nil {
		if ips, err = s.Resolve(ctx, host); err != nil {
			return nil, err
		}
	}
	err = errors.New("нет адреса")
	for i, ip := range ips {
		if i == 3 {
			break
		}
		tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		c, err = s.Dial(tctx, net.JoinHostPort(ip, port))
		cancel()
		if err == nil {
			return c, nil
		}
	}
	return nil, err
}

// hello это начало SOCKS5: пароль и куда соединяться.
func (s *Server) hello(c net.Conn) (host, port string, err error) {
	bad := errors.New("не SOCKS5")
	b := make([]byte, 513)
	read := func(n int) []byte {
		if err == nil {
			_, err = io.ReadFull(c, b[:n])
		}
		return b[:n]
	}
	if h := read(2); err != nil || h[0] != 5 {
		return "", "", bad
	}
	read(int(b[1]))
	c.Write([]byte{5, 2})
	if h := read(2); err != nil || h[0] != 1 {
		return "", "", bad
	}
	user := string(read(int(b[1])))
	n := int(read(1)[0])
	pass := string(read(n))
	if err != nil || user != s.User || pass != s.Pass {
		c.Write([]byte{1, 1})
		return "", "", bad
	}
	c.Write([]byte{1, 0})
	h := read(4)
	if err != nil || h[0] != 5 || h[1] != 1 {
		return "", "", bad
	}
	switch h[3] {
	case 1:
		host = net.IP(read(4)).String()
	case 4:
		host = net.IP(read(16)).String()
	case 3:
		n := int(read(1)[0])
		host = string(read(n))
	default:
		return "", "", bad
	}
	p := read(2)
	return host, strconv.Itoa(int(p[0])<<8 | int(p[1])), err
}
