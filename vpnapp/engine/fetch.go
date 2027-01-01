package engine

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Version это проверенная версия движка. Новая ставится только вместе с новой
// версией программы: суммы ниже посчитаны заранее.
const Version = "v1.19.36"

type asset struct{ name, sha string }

var assets = map[string]asset{
	"windows/amd64": {"mihomo-windows-amd64-compatible-" + Version + ".zip", "db4f54de11ebc2e8dcfeb1fe5bee722a4cdcafe66c5f79fc652a55ad98911609"},
	"darwin/arm64":  {"mihomo-darwin-arm64-" + Version + ".gz", "49ef7ee8877093f645c1c3b233af7846411591fca2c02c95e9626ae558536acb"},
	"darwin/amd64":  {"mihomo-darwin-amd64-compatible-" + Version + ".gz", "36cd7990fe964a73fc17d0cfa7faf95e29e2d4cdfbd7c810bdb395f3e34c3f63"},
	"linux/amd64":   {"mihomo-linux-amd64-compatible-" + Version + ".gz", "fd5dffb1d8b3a9428fc63b42dc31c7620165cb46a76e0fe313eb1d41ef4d0f69"}, // только для проверки
}

const maxEngine = 200 << 20

// Ensure отдаёт путь к движку и его сумму. Если его ещё нет, скачивает с
// GitHub и сверяет с суммой, записанной в программе.
func Ensure(ctx context.Context, hc *http.Client, dir string) (path, sum string, err error) {
	a, ok := assets[runtime.GOOS+"/"+runtime.GOARCH]
	if !ok {
		return "", "", errors.New("для этого компьютера движка VPN нет")
	}
	exe := filepath.Join(dir, "mihomo-"+Version)
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	mark := exe + ".sha256"
	if b, e := os.ReadFile(mark); e == nil {
		if s, e := fileSum(exe); e == nil && s == string(b) {
			return exe, s, nil
		}
	}
	// Человек мог скачать архив сам, если GitHub не открывается.
	pack, e := os.ReadFile(filepath.Join(dir, a.name))
	if e != nil || sumOf(pack) != a.sha {
		if pack, err = download(ctx, hc, "https://github.com/MetaCubeX/mihomo/releases/download/"+Version+"/"+a.name); err != nil {
			return "", "", fmt.Errorf("движок VPN не скачался: %w", err)
		}
		if sumOf(pack) != a.sha {
			return "", "", errors.New("контрольная сумма движка VPN не совпала, не запускаю")
		}
	}
	bin, err := unpack(a.name, pack)
	if err != nil {
		return "", "", fmt.Errorf("движок VPN не распаковался: %w", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(exe+".new", bin, 0o755); err != nil {
		return "", "", err
	}
	if err := os.Rename(exe+".new", exe); err != nil {
		return "", "", err
	}
	sum = sumOf(bin)
	return exe, sum, os.WriteFile(mark, []byte(sum), 0o644)
}

func sumOf(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func fileSum(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	_, err = io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), err
}

func download(ctx context.Context, hc *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	res, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub ответил %d", res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxEngine+1))
	if len(b) > maxEngine {
		return nil, errors.New("файл слишком большой")
	}
	return b, err
}

func unpack(name string, b []byte) ([]byte, error) {
	if strings.HasSuffix(name, ".gz") {
		z, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		return io.ReadAll(io.LimitReader(z, maxEngine))
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, err
	}
	for _, f := range z.File {
		if strings.HasSuffix(strings.ToLower(f.Name), ".exe") {
			r, err := f.Open()
			if err != nil {
				return nil, err
			}
			defer r.Close()
			return io.ReadAll(io.LimitReader(r, maxEngine))
		}
	}
	return nil, errors.New("в архиве нет программы")
}
