// Package ui это окно программы: страница и то, что она просит у core.
package ui

import (
	"context"
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
	"time"

	"zapretvpn/apps"
	"zapretvpn/core"
	"zapretvpn/engine"
)

//go:embed page
var page embed.FS

// Page это файлы окна.
func Page() fs.FS { f, _ := fs.Sub(page, "page"); return f }

// Handler отвечает странице. Порта в сети у него нет: окно обращается к нему
// внутри самой программы.
func Handler(c *core.Core) http.Handler {
	m := http.NewServeMux()
	get := func(path string, f func(r *http.Request) (any, error)) {
		m.HandleFunc("GET /api/"+path, func(w http.ResponseWriter, r *http.Request) { v, err := f(r); reply(w, v, err) })
	}
	type body struct {
		On         bool
		Mode       engine.Mode
		Name, Text string
		ID, Node   string
		Apps       []core.Chosen
		Sites      []string
	}
	post := func(path string, f func(ctx context.Context, b body) error) {
		m.HandleFunc("POST /api/"+path, func(w http.ResponseWriter, r *http.Request) {
			var b body
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&b); err != nil {
				http.Error(w, "плохой запрос", http.StatusBadRequest)
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			reply(w, map[string]bool{"ok": true}, f(ctx, b))
		})
	}
	get("state", func(*http.Request) (any, error) { return c.View(), nil })
	get("apps", func(*http.Request) (any, error) { return apps.List() })
	post("power", func(_ context.Context, b body) error { return c.Power(b.On) })
	post("mode", func(_ context.Context, b body) error { return c.SetMode(b.Mode) })
	post("add", func(ctx context.Context, b body) error { return c.Add(ctx, b.Name, b.Text) })
	post("choose", func(_ context.Context, b body) error { return c.Choose(b.ID, b.Node) })
	post("delete", func(_ context.Context, b body) error { return c.Delete(b.ID) })
	post("refresh", func(ctx context.Context, b body) error { return c.Refresh(ctx, b.ID) })
	post("apps", func(_ context.Context, b body) error { return c.SetApps(b.Apps) })
	post("sites", func(_ context.Context, b body) error { return c.SetSites(b.Sites) })
	post("rerank", func(context.Context, body) error { return c.Rerank() })
	return m
}

func reply(w http.ResponseWriter, v any, err error) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		v = map[string]string{"error": err.Error()}
	}
	json.NewEncoder(w).Encode(v)
}
