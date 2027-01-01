package main

import "os/exec"

const mac = true

func webData(string) string { return "" }
func alone() bool           { return true }

func fatal(s string) {
	// Текст отдаётся отдельным аргументом и командой стать не может.
	exec.Command("/usr/bin/osascript", "-e", "on run a", "-e", `display alert "ZapretVPN" message (item 1 of a) as critical`, "-e", "end run", s).Run()
}
