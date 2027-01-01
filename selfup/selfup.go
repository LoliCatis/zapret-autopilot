// Package selfup обновляет сам автопилот с его страницы релизов на GitHub.
//
// Программа работает с правами администратора, поэтому суммы с той же страницы
// мало: кто подменит архив, подменит и сумму. Каждый релиз подписан ключом,
// которого на GitHub нет, а открытая половина ключа вшита в программу.
package selfup

import (
	"archive/zip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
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
	"strconv"
	"strings"
	"time"

	"zapret-autopilot/release"
)

const (
	header = "zapret-autopilot update v1"
	maxZip = 64 << 20
	maxExe = 64 << 20
	exe    = "ZapretAutopilot.exe"
)

// Info это новая версия, подпись которой уже проверена.
type Info struct {
	Version string
	URL     string
	SHA256  string
	Size    int64
}

// Client ходит на страницу релизов автопилота.
type Client struct {
	HTTP *http.Client
	API  string // список релизов
	Base string // начало адреса файлов
	Key  string // открытый ключ, base64
}

var versionRe = regexp.MustCompile(`^\d{1,4}(\.\d{1,4}){1,2}$`)

// File это имя архива версии v. Рядом лежит подпись с тем же именем и .sig.
func File(v string) string { return "ZapretAutopilot-" + v + ".zip" }

func text(v string, size int64, sum string) string {
	return fmt.Sprintf("%s\nversion %s\nfile %s\nsize %d\nsha256 %s\n", header, v, File(v), size, sum)
}

// Sign делает файл подписи для архива.
func Sign(key ed25519.PrivateKey, v string, size int64, sum string) string {
	t := text(v, size, sum)
	return t + "signature " + base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(t))) + "\n"
}

// Verify проверяет подпись и то, что подписана именно версия v. Иначе старый,
// честно подписанный архив можно было бы выдать за новый.
func Verify(pub, v, sig string) (size int64, sum string, err error) {
	k, err := base64.StdEncoding.DecodeString(pub)
	if err != nil || len(k) != ed25519.PublicKeySize {
		return 0, "", errors.New("в программе нет ключа для проверки обновлений")
	}
	t, s, ok := strings.Cut(strings.ReplaceAll(sig, "\r", ""), "signature ")
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if !ok || err != nil || !ed25519.Verify(k, []byte(t), raw) {
		return 0, "", errors.New("подпись обновления не сошлась, не ставлю")
	}
	l := strings.Split(t, "\n")
	if len(l) != 6 {
		return 0, "", errors.New("непонятная подпись обновления")
	}
	size, err = strconv.ParseInt(strings.TrimPrefix(l[3], "size "), 10, 64)
	sum = strings.TrimPrefix(l[4], "sha256 ")
	if err != nil || size <= 0 || size > maxZip || t != text(v, size, sum) {
		return 0, "", errors.New("подпись обновления от другой версии, не ставлю")
	}
	return size, sum, nil
}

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
		return fmt.Errorf("GitHub ответил %d", res.StatusCode)
	}
	n, err := io.Copy(w, io.LimitReader(res.Body, limit+1))
	if err != nil {
		return err
	}
	if n > limit {
		return errors.New("файл больше разрешённого")
	}
	return nil
}

// Find ищет самую новую версию новее current. Читает общий список, а не
// releases/latest: тот не показывает релизы с пометкой pre-release.
// Второй ответ false, если новее ничего нет.
func (c *Client) Find(ctx context.Context, current string) (Info, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var b strings.Builder
	if err := c.get(ctx, c.API, 8<<20, &b); err != nil {
		return Info{}, false, err
	}
	var list []struct {
		Tag    string `json:"tag_name"`
		Draft  bool   `json:"draft"`
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.Unmarshal([]byte(b.String()), &list); err != nil {
		return Info{}, false, errors.New("непонятный ответ GitHub")
	}
	best, sig := Info{Version: current}, ""
	for _, r := range list {
		v := strings.TrimPrefix(r.Tag, "v")
		if r.Draft || !versionRe.MatchString(v) || !release.Newer(v, best.Version) {
			continue
		}
		zipURL, sigURL := c.Base+r.Tag+"/"+File(v), c.Base+r.Tag+"/"+File(v)+".sig"
		found := 0
		for _, a := range r.Assets {
			if a.URL == zipURL || a.URL == sigURL {
				found++
			}
		}
		if found == 2 { // без подписи релиз не считается
			best, sig = Info{Version: v, URL: zipURL}, sigURL
		}
	}
	if sig == "" {
		return Info{}, false, nil
	}
	b.Reset()
	if err := c.get(ctx, sig, 4<<10, &b); err != nil {
		return Info{}, false, err
	}
	var err error
	best.Size, best.SHA256, err = Verify(c.Key, best.Version, b.String())
	return best, err == nil, err
}

// Fetch скачивает архив в dir, сверяет с подписью и достаёт оттуда программу.
// В dir должен писать только администратор: оттуда программу и запустят.
func (c *Client) Fetch(ctx context.Context, in Info, dir string) (string, error) {
	if err := os.RemoveAll(dir); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	f, err := os.Create(filepath.Join(dir, "download.zip"))
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if err := c.get(ctx, in.URL, in.Size, io.MultiWriter(f, h)); err != nil {
		return "", fmt.Errorf("загрузка: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if st.Size() != in.Size || hex.EncodeToString(h.Sum(nil)) != in.SHA256 {
		return "", errors.New("скачанный архив не совпал с подписью, не ставлю")
	}
	z, err := zip.NewReader(f, st.Size())
	if err != nil {
		return "", err
	}
	for _, e := range z.File {
		if path.Base(e.Name) != exe || !e.Mode().IsRegular() {
			continue
		}
		r, err := e.Open()
		if err != nil {
			return "", err
		}
		defer r.Close()
		out := filepath.Join(dir, exe)
		return out, write(out, io.LimitReader(r, maxExe))
	}
	return "", errors.New("в архиве нет программы")
}

func write(p string, r io.Reader) error {
	f, err := os.OpenFile(p, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	if err == nil {
		err = f.Sync() // пропадёт свет, файл останется целым
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// Swap это замена программы в два шага: Prepare можно делать при работающем
// обходе, Do только переименовывает.
type Swap struct {
	cur, next, old string
}

// Prepare кладёт новую программу рядом с текущей. Текущую не трогает.
func Prepare(cur, fresh, curVersion string) (*Swap, error) {
	base := strings.TrimSuffix(cur, filepath.Ext(cur))
	s := &Swap{cur: cur, next: base + ".new.exe", old: base + ".old-" + curVersion + ".exe"}
	f, err := os.Open(fresh)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := write(s.next, f); err != nil {
		os.Remove(s.next)
		return nil, err
	}
	return s, nil
}

// Do ставит новую программу на место текущей. Текущая остаётся рядом с
// именем .old-ВЕРСИЯ. Запущенный exe Windows переименовать разрешает.
func (s *Swap) Do() error {
	os.Remove(s.old)
	if err := os.Rename(s.cur, s.old); err != nil {
		os.Remove(s.next)
		return err
	}
	if err := os.Rename(s.next, s.cur); err != nil {
		return errors.Join(err, os.Rename(s.old, s.cur))
	}
	return nil
}

// Undo возвращает прежнюю программу.
func (s *Swap) Undo() error {
	bad := s.next // неудачную отодвигаем, чтобы освободить имя
	os.Remove(bad)
	if err := os.Rename(s.cur, bad); err != nil {
		return err
	}
	if err := os.Rename(s.old, s.cur); err != nil {
		return errors.Join(err, os.Rename(bad, s.cur))
	}
	os.Remove(bad)
	return nil
}

// Cancel убирает подготовленную программу, если ставить её не стали.
func (s *Swap) Cancel() { os.Remove(s.next) }

// Old это имя файла прежней версии.
func (s *Swap) Old() string { return filepath.Base(s.old) }
