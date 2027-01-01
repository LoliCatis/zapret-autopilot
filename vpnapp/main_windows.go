package main

import (
	"path/filepath"

	"golang.org/x/sys/windows"

	"zapret-autopilot/winsys"
)

const mac = false

func webData(dir string) string { return filepath.Join(dir, "window") }

// alone занимает место: два запрета сразу мешают друг другу.
func alone() bool { _, ok := winsys.OneCopy(); return ok }

func fatal(s string) {
	t, _ := windows.UTF16PtrFromString(s)
	h, _ := windows.UTF16PtrFromString("ZapretVPN")
	windows.MessageBox(0, t, h, windows.MB_ICONERROR)
}
