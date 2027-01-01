package core

import "syscall"

func hide() *syscall.SysProcAttr { return &syscall.SysProcAttr{HideWindow: true} }
