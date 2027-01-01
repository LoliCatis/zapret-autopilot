package core

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
)

// Linux нужен только для проверок при разработке. Он повторяет устройство
// Мака: встроенный запрет и движок, который остаётся ждать.
const (
	keepEngine = true
	tunName    = "zvpn"
)

func Root() (string, error) { return filepath.Join(os.TempDir(), "zapretvpn-dev"), nil }

func foreign() string { return "" }

func launch(_ context.Context, dir, exe, _ string, idle []byte) (*running, error) {
	run := filepath.Join(dir, "vpn", "run")
	os.MkdirAll(run, 0o755)
	lf, err := os.Create(filepath.Join(dir, "engine.log"))
	if err != nil {
		return nil, err
	}
	defer lf.Close()
	cmd := exec.Command(exe, "-d", run, "-f", "-")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(idle), lf, lf
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	return &running{alive: func() bool {
		select {
		case <-done:
			return false
		default:
			return true
		}
	}, stop: func() error { cmd.Process.Kill(); <-done; return nil }}, nil
}
