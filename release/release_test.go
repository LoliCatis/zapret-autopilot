package release

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mkzip(t *testing.T, files map[string]string) []byte {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for n, s := range files {
		w, err := z.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(s))
	}
	z.Close()
	return b.Bytes()
}

func server(t *testing.T, body []byte, digest, tag string) *Client {
	mux := http.NewServeMux()
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	name := "zapret-discord-youtube-" + tag + ".zip"
	c := &Client{HTTP: s.Client(), API: s.URL + "/api", Base: s.URL + "/dl/", Bundle: s.URL + "/bundle"}
	mux.HandleFunc("/api", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"tag_name":%q,"published_at":"2026-12-03T11:32:56Z","assets":[{"name":%q,"browser_download_url":%q,"digest":%q}]}`,
			tag, name, c.Base+tag+"/"+name, digest)
	})
	mux.HandleFunc("/dl/", func(w http.ResponseWriter, _ *http.Request) { w.Write(body) })
	mux.HandleFunc("/bundle", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("engine-from-author")) })
	return c
}

func sha(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func TestFetch(t *testing.T) {
	body := mkzip(t, map[string]string{"z-3.0/service.bat": "x", "z-3.0/bin/winws2.exe": "e", "z-3.0/lists/a.txt": "l"})
	c := server(t, body, "sha256:"+sha(body), "3.0.0")
	in, err := c.Latest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "eng", "3.0.0")
	if err := c.Fetch(context.Background(), in, dest); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "lists", "a.txt")); string(b) != "l" {
		t.Error("файл не распаковался")
	}
	if es, _ := os.ReadDir(filepath.Dir(dest)); len(es) != 1 {
		t.Errorf("остался мусор: %v", es)
	}
	in.SHA256 = strings.Repeat("0", 64)
	d2 := dest + "x"
	if err := c.Fetch(context.Background(), in, d2); err == nil {
		t.Error("чужая сумма прошла")
	}
	if _, err := os.Stat(d2); err == nil {
		t.Error("папка с плохим архивом осталась")
	}
}

func TestLatestRejects(t *testing.T) {
	if _, err := server(t, nil, "", "3.0.0").Latest(context.Background()); err == nil {
		t.Error("релиз без суммы прошёл")
	}
	if _, err := server(t, nil, "sha256:"+strings.Repeat("0", 64), "../../x").Latest(context.Background()); err == nil {
		t.Error("странная версия прошла")
	}
}

func TestUnpackRejects(t *testing.T) {
	for _, n := range []string{"z/../../evil.txt", "z/..\\evil.txt", "z/bin/evil.exe", "z/run.exe", "other/file.txt"} {
		b := mkzip(t, map[string]string{"z/service.bat": "x", n: "e"})
		if err := Unpack(bytes.NewReader(b), int64(len(b)), t.TempDir()); err == nil {
			t.Errorf("пропустила %s", n)
		}
	}
}

func TestNewer(t *testing.T) {
	for _, c := range [][2]string{{"2.0.1", "2.0.0"}, {"2.0.0", "1.10.4"}, {"1.10.0", "1.9.9d"}, {"1.9.9d", "1.9.9"}, {"2.1", "2.0.9"}} {
		if !Newer(c[0], c[1]) || Newer(c[1], c[0]) || Newer(c[0], c[0]) {
			t.Errorf("%v", c)
		}
	}
}

// Настоящий релиз: файлы драйвера закреплены, движок знакомый.
func TestTrustReal(t *testing.T) {
	dirs := os.Getenv("FLOWSEAL_DIRS")
	if dirs == "" {
		t.Skip()
	}
	c := server(t, nil, "", "1.0")
	for _, d := range strings.Split(dirs, ":") {
		if _, err := c.Trust(context.Background(), d, nil); err != nil {
			t.Errorf("%s: %v", d, err)
		}
	}
	d := t.TempDir()
	os.CopyFS(d, os.DirFS(strings.Split(dirs, ":")[0]))
	exe := filepath.Join(d, "bin", "winws2.exe")
	os.WriteFile(exe, []byte("unknown"), 0o644)
	sum, err := c.Trust(context.Background(), d, nil)
	if !errors.Is(err, ErrEngine) {
		t.Errorf("незнакомый движок: %v", err)
	}
	if _, err := c.Trust(context.Background(), d, []string{sum}); err != nil {
		t.Errorf("разрешённый движок: %v", err)
	}
	os.WriteFile(exe, []byte("engine-from-author"), 0o644)
	if _, err := c.Trust(context.Background(), d, nil); err != nil {
		t.Errorf("движок автора: %v", err)
	}
	os.WriteFile(filepath.Join(d, "bin", "WinDivert64.sys"), []byte("x"), 0o644)
	if _, err := c.Trust(context.Background(), d, []string{sum}); err == nil || errors.Is(err, ErrEngine) {
		t.Errorf("чужой драйвер: %v", err)
	}
}
