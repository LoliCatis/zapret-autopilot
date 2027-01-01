// Package release скачивает, проверяет и распаковывает релизы Flowseal.
package release

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	apiLatest    = "https://api.github.com/repos/Flowseal/zapret-discord-youtube/releases/latest"
	downloadBase = "https://github.com/Flowseal/zapret-discord-youtube/releases/download/"
	// Сборка автора движка. Второй источник, чтобы не верить одному Flowseal.
	bundleEngine = "https://raw.githubusercontent.com/bol-van/zapret-win-bundle/master/zapret-winws/winws2.exe"

	maxZip      = 64 << 20
	maxUnpacked = 200 << 20
	maxFiles    = 2000

	// MinAge: свежий релиз сам не ставится двое суток. Если в нём беда,
	// её успеют заметить другие.
	MinAge = 48 * time.Hour
)

// Файлы драйвера и cygwin. 30 декабря 2026 совпали у Flowseal и у автора движка.
var pinned = map[string]string{
	"windivert64.sys": "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2",
	"windivert.dll":   "16abd6a029e65557c6a309bea7b13bf81fff4e193567582e1cddbf6719f323e0",
	"cygwin1.dll":     "103104a52e5293ce418944725df19e2bf81ad9269b9a120d71d39028e821499b",
}

// Известные winws2.exe.
var engines = map[string]string{
	"9f25492575ff7c3f9e0d6211daac85704c309a0ca695423f0276d9ebde3156aa": "Flowseal 2.0.0",
	"9f03a077ddf22cc5704176bd5c2bcbf54246f83bf3f04d001301f91e2408ed2d": "сборка автора движка, 13 декабря 2026",
}

// Info описывает релиз.
type Info struct {
	Version   string
	URL       string
	SHA256    string
	Published time.Time
}

// Client ходит в интернет. Поля меняются только в тестах.
type Client struct {
	HTTP   *http.Client
	API    string
	Base   string
	Bundle string
	Local  string // папка, где может лежать архив, скачанный руками
}

func NewClient() *Client {
	return &Client{HTTP: &http.Client{Timeout: 5 * time.Minute}, API: apiLatest, Base: downloadBase, Bundle: bundleEngine}
}

var (
	versionRe = regexp.MustCompile(`^\d+(\.\d+){1,3}[a-z]?$`)
	shaRe     = regexp.MustCompile(`^sha256:([0-9a-f]{64})$`)
)

func (c *Client) get(ctx context.Context, url string, limit int64, w io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "zapret-autopilot")
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("сервер ответил %d", res.StatusCode)
	}
	n, err := io.Copy(w, io.LimitReader(res.Body, limit+1))
	if err != nil {
		return err
	}
	if n > limit {
		return errors.New("файл больше разрешённого")
	}
	if res.ContentLength >= 0 && n != res.ContentLength {
		return errors.New("файл скачался не целиком")
	}
	return nil
}

// Latest спрашивает у GitHub последний обычный релиз.
func (c *Client) Latest(ctx context.Context) (Info, error) {
	var buf strings.Builder
	if err := c.get(ctx, c.API, 4<<20, &buf); err != nil {
		return Info{}, fmt.Errorf("список релизов: %w", err)
	}
	var r struct {
		Tag        string    `json:"tag_name"`
		Draft      bool      `json:"draft"`
		Prerelease bool      `json:"prerelease"`
		Published  time.Time `json:"published_at"`
		Assets     []struct {
			Name   string `json:"name"`
			URL    string `json:"browser_download_url"`
			Digest string `json:"digest"`
		} `json:"assets"`
	}
	if err := json.Unmarshal([]byte(buf.String()), &r); err != nil {
		return Info{}, fmt.Errorf("список релизов: %w", err)
	}
	if r.Draft || r.Prerelease || !versionRe.MatchString(r.Tag) {
		return Info{}, fmt.Errorf("последний релиз %q не похож на обычный", r.Tag)
	}
	want := "zapret-discord-youtube-" + r.Tag + ".zip"
	for _, a := range r.Assets {
		if a.Name != want {
			continue
		}
		m := shaRe.FindStringSubmatch(a.Digest)
		if m == nil {
			return Info{}, errors.New("у архива на GitHub нет контрольной суммы")
		}
		if a.URL != c.Base+r.Tag+"/"+want {
			return Info{}, errors.New("архив лежит не на странице релизов Flowseal")
		}
		return Info{Version: r.Tag, URL: a.URL, SHA256: m[1], Published: r.Published}, nil
	}
	return Info{}, fmt.Errorf("в релизе %s нет архива %s", r.Tag, want)
}

// Newer говорит, что версия a новее b.
func Newer(a, b string) bool {
	pa, pb := versionParts(a), versionParts(b)
	for i := range pa {
		if pa[i] != pb[i] {
			return pa[i] > pb[i]
		}
	}
	return false
}

func versionParts(v string) (p [5]int) {
	if n := len(v); n > 0 && v[n-1] >= 'a' && v[n-1] <= 'z' {
		p[4], v = int(v[n-1]-'a'+1), v[:n-1]
	}
	for i, s := range strings.SplitN(v, ".", 4) {
		fmt.Sscanf(s, "%d", &p[i])
	}
	return
}

// fromLocal берёт архив, который человек скачал браузером и положил рядом с
// программой. Чужой архив не подойдёт: сумма сверяется заранее.
func (c *Client) fromLocal(in Info, w io.Writer) bool {
	if c.Local == "" {
		return false
	}
	p := filepath.Join(c.Local, "zapret-discord-youtube-"+in.Version+".zip")
	if sum, err := fileSHA(p); err != nil || sum != in.SHA256 {
		return false
	}
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	_, err = io.Copy(w, f)
	return err == nil
}

// Fetch скачивает релиз, сверяет сумму и распаковывает в dest.
// Папка dest появляется только целиком готовой.
func (c *Client) Fetch(ctx context.Context, in Info, dest string) error {
	if _, err := os.Stat(dest); err == nil {
		return fmt.Errorf("папка %s уже есть", dest)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(dest), "download-*.zip")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	h := sha256.New()
	if !c.fromLocal(in, io.MultiWriter(f, h)) {
		if err := c.get(ctx, in.URL, maxZip, io.MultiWriter(f, h)); err != nil {
			return fmt.Errorf("загрузка: %w", err)
		}
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != in.SHA256 {
		return errors.New("контрольная сумма не совпала, архив не ставлю")
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dest), "unpack-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if err := Unpack(f, st.Size(), tmp); err != nil {
		return fmt.Errorf("распаковка: %w", err)
	}
	return os.Rename(tmp, dest)
}

// Unpack распаковывает архив без верхней папки. Запускаемые файлы берёт
// только те четыре, что нужны движку.
func Unpack(r io.ReaderAt, size int64, dest string) error {
	z, err := zip.NewReader(r, size)
	if err != nil {
		return err
	}
	if len(z.File) > maxFiles {
		return errors.New("слишком много файлов")
	}
	root := ""
	for _, f := range z.File {
		if path.Base(f.Name) == "service.bat" && strings.Count(f.Name, "/") <= 1 {
			root = strings.TrimSuffix(f.Name, "service.bat")
		}
	}
	var total int64
	for _, f := range z.File {
		name := strings.TrimPrefix(f.Name, root)
		if name == "" || strings.HasSuffix(f.Name, "/") {
			continue
		}
		if !strings.HasPrefix(f.Name, root) || strings.ContainsAny(name, `\:`) || !filepath.IsLocal(filepath.FromSlash(name)) {
			return fmt.Errorf("подозрительный путь %q", f.Name)
		}
		if !f.Mode().IsRegular() {
			return fmt.Errorf("не обычный файл %q", f.Name)
		}
		switch strings.ToLower(path.Ext(name)) {
		case ".exe", ".dll", ".sys", ".com", ".scr", ".msi":
			low := strings.ToLower(name)
			_, ok := pinned[strings.TrimPrefix(low, "bin/")]
			if !strings.HasPrefix(low, "bin/") || (!ok && low != "bin/winws2.exe") {
				return fmt.Errorf("незнакомая программа внутри архива: %s", name)
			}
		}
		src, err := f.Open()
		if err != nil {
			return err
		}
		p := filepath.Join(dest, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			src.Close()
			return err
		}
		out, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			src.Close()
			return err
		}
		n, err := io.Copy(out, io.LimitReader(src, maxUnpacked-total+1))
		src.Close()
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		if total += n; total > maxUnpacked {
			return errors.New("архив слишком большой")
		}
	}
	return nil
}

func fileSHA(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ErrEngine: движок новый и сверить его не с чем. Нужен ответ человека.
var ErrEngine = errors.New("в релизе новый движок, и у автора движка такого файла я не нашла")

// Trust сверяет запускаемые файлы. known это суммы winws2.exe, которые
// человек уже разрешил. Возвращает сумму winws2.exe.
func (c *Client) Trust(ctx context.Context, dir string, known []string) (string, error) {
	for name, want := range pinned {
		got, err := fileSHA(filepath.Join(dir, "bin", pinnedCase(dir, name)))
		if err != nil {
			return "", fmt.Errorf("нет файла %s: антивирус мог его удалить (%w)", name, err)
		}
		if got != want {
			return "", fmt.Errorf("файл %s не тот, что я проверяла. Такой релиз не запускаю", name)
		}
	}
	sum, err := fileSHA(filepath.Join(dir, "bin", "winws2.exe"))
	if err != nil {
		return "", fmt.Errorf("нет winws2.exe: антивирус мог его удалить (%w)", err)
	}
	if _, ok := engines[sum]; ok {
		return sum, nil
	}
	for _, k := range known {
		if k == sum {
			return sum, nil
		}
	}
	h := sha256.New()
	if err := c.get(ctx, c.Bundle, maxZip, h); err == nil && hex.EncodeToString(h.Sum(nil)) == sum {
		return sum, nil
	}
	return sum, ErrEngine
}

// pinnedCase находит файл без учёта регистра букв (важно только в тестах на Linux).
func pinnedCase(dir, low string) string {
	es, _ := os.ReadDir(filepath.Join(dir, "bin"))
	for _, e := range es {
		if strings.EqualFold(e.Name(), low) {
			return e.Name()
		}
	}
	return low
}
