package selfup

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type gh struct {
	files map[string][]byte // путь после /dl/
	rels  []map[string]any
	code  int
}

func archive(t *testing.T, body string) []byte {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for n, d := range map[string]string{"ZapretAutopilot/ПРОЧТИ.txt": "текст", "ZapretAutopilot/ZapretAutopilot.exe": body} {
		w, err := z.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(d))
	}
	z.Close()
	return b.Bytes()
}

func setup(t *testing.T) (*gh, *Client, ed25519.PrivateKey) {
	pub, key, _ := ed25519.GenerateKey(nil)
	g := &gh{files: map[string][]byte{}, code: 200}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g.code != 200 {
			w.WriteHeader(g.code)
			return
		}
		if r.URL.Path == "/api" {
			json.NewEncoder(w).Encode(g.rels)
			return
		}
		b, ok := g.files[strings.TrimPrefix(r.URL.Path, "/dl/")]
		if !ok {
			w.WriteHeader(404)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(s.Close)
	return g, &Client{HTTP: s.Client(), API: s.URL + "/api", Base: s.URL + "/dl/", Key: base64.StdEncoding.EncodeToString(pub)}, key
}

func (g *gh) add(c *Client, key ed25519.PrivateKey, v string, zip []byte, pre, draft bool) {
	h := sha256.Sum256(zip)
	tag := "v" + v
	g.files[tag+"/"+File(v)] = zip
	g.files[tag+"/"+File(v)+".sig"] = []byte(Sign(key, v, int64(len(zip)), hex.EncodeToString(h[:])))
	g.rels = append(g.rels, map[string]any{"tag_name": tag, "prerelease": pre, "draft": draft, "assets": []map[string]string{
		{"name": File(v), "browser_download_url": c.Base + tag + "/" + File(v)},
		{"name": File(v) + ".sig", "browser_download_url": c.Base + tag + "/" + File(v) + ".sig"},
	}})
}

func TestFindAndFetch(t *testing.T) {
	g, c, key := setup(t)
	ctx := context.Background()
	if _, ok, err := c.Find(ctx, "0.2"); ok || err != nil {
		t.Errorf("пустой список: %v %v", ok, err)
	}
	g.add(c, key, "0.3", archive(t, "третья"), true, false)
	g.add(c, key, "0.10", archive(t, "десятая"), true, false)
	g.add(c, key, "0.11", archive(t, "черновик"), true, true)
	g.add(c, key, "0.2", archive(t, "вторая"), true, false)
	g.rels = append(g.rels, map[string]any{"tag_name": "v9.9"}, map[string]any{"tag_name": "чужое"})
	in, ok, err := c.Find(ctx, "0.2")
	if !ok || err != nil || in.Version != "0.10" {
		t.Fatalf("%+v %v %v", in, ok, err)
	}
	p, err := c.Fetch(ctx, in, filepath.Join(t.TempDir(), "up"))
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "десятая" {
		t.Errorf("%q", b)
	}
	if _, ok, err := c.Find(ctx, "0.10"); ok || err != nil {
		t.Errorf("своя же версия показалась новой: %v %v", ok, err)
	}
}

func TestPrivateRepoIsAnError(t *testing.T) {
	g, c, _ := setup(t)
	g.code = 404
	if _, ok, err := c.Find(context.Background(), "0.2"); ok || err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("%v %v", ok, err)
	}
}

func TestForgedUpdates(t *testing.T) {
	_, other, _ := ed25519.GenerateKey(nil)
	for name, spoil := range map[string]func(g *gh, c *Client, key ed25519.PrivateKey){
		"чужой ключ": func(g *gh, c *Client, _ ed25519.PrivateKey) {
			g.add(c, other, "0.3", archive(t, "злая"), true, false)
		},
		"подменён архив": func(g *gh, c *Client, key ed25519.PrivateKey) {
			g.add(c, key, "0.3", archive(t, "хорошая"), true, false)
			b := g.files["v0.3/"+File("0.3")]
			b[len(b)/2] ^= 1
		},
		"обрыв загрузки": func(g *gh, c *Client, key ed25519.PrivateKey) {
			g.add(c, key, "0.3", archive(t, "хорошая"), true, false)
			g.files["v0.3/"+File("0.3")] = g.files["v0.3/"+File("0.3")][:50]
		},
		"старый архив под новым номером": func(g *gh, c *Client, key ed25519.PrivateKey) {
			g.add(c, key, "0.1", archive(t, "старая"), true, false)
			g.add(c, key, "0.3", archive(t, "x"), true, false)
			g.files["v0.3/"+File("0.3")] = g.files["v0.1/"+File("0.1")]
			g.files["v0.3/"+File("0.3")+".sig"] = g.files["v0.1/"+File("0.1")+".sig"]
		},
		"правка в подписи": func(g *gh, c *Client, key ed25519.PrivateKey) {
			g.add(c, key, "0.3", archive(t, "x"), true, false)
			n := "v0.3/" + File("0.3") + ".sig"
			g.files[n] = bytes.Replace(g.files[n], []byte("size "), []byte("size 1"), 1)
		},
		"подпись пустая": func(g *gh, c *Client, key ed25519.PrivateKey) {
			g.add(c, key, "0.3", archive(t, "x"), true, false)
			g.files["v0.3/"+File("0.3")+".sig"] = nil
		},
	} {
		g, c, key := setup(t)
		spoil(g, c, key)
		in, ok, err := c.Find(context.Background(), "0.2")
		if err == nil && ok {
			_, err = c.Fetch(context.Background(), in, filepath.Join(t.TempDir(), "up"))
		}
		if err == nil {
			t.Errorf("%s: прошло", name)
		} else {
			t.Logf("%s: %v", name, err)
		}
	}
	g, c, key := setup(t)
	g.add(c, key, "0.3", archive(t, "x"), true, false)
	c.Key = ""
	if _, ok, err := c.Find(context.Background(), "0.2"); ok || err == nil {
		t.Error("без ключа в программе обновление прошло")
	}
}

func TestSwap(t *testing.T) {
	dir := t.TempDir()
	cur, fresh := filepath.Join(dir, "ZapretAutopilot.exe"), filepath.Join(t.TempDir(), "fresh.exe")
	read := func(n string) string { b, _ := os.ReadFile(filepath.Join(dir, n)); return string(b) }
	os.WriteFile(cur, []byte("0.2"), 0o755)
	os.WriteFile(fresh, []byte("0.3"), 0o755)
	s, err := Prepare(cur, fresh, "0.2")
	if err != nil || read("ZapretAutopilot.exe") != "0.2" {
		t.Fatal("подготовка тронула программу", err)
	}
	if err := s.Do(); err != nil || read("ZapretAutopilot.exe") != "0.3" || read(s.Old()) != "0.2" {
		t.Fatal("замена", err)
	}
	if err := s.Undo(); err != nil || read("ZapretAutopilot.exe") != "0.2" {
		t.Fatal("возврат", err)
	}
	if es, _ := os.ReadDir(dir); len(es) != 1 {
		t.Errorf("остался мусор: %v", es)
	}
}
