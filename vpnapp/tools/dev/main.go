//go:build linux

// Dev показывает окно программы в браузере. Только для разработки на Linux.
package main

import (
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"zapretvpn/core"
	"zapretvpn/ui"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8099", "адрес")
	dir := flag.String("dir", "", "папка программы")
	flag.Parse()
	if *dir == "" {
		*dir, _ = core.Root()
	}
	c, err := core.New(*dir)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	m := http.NewServeMux()
	m.Handle("/api/", ui.Handler(c))
	m.Handle("/", http.FileServerFS(ui.Page()))
	go func() { fmt.Println(http.ListenAndServe(*addr, m)) }()
	s := make(chan os.Signal, 1)
	signal.Notify(s, os.Interrupt, syscall.SIGTERM)
	<-s
	c.Close()
}
