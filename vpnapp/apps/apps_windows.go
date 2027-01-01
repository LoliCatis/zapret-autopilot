package apps

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32       = windows.NewLazySystemDLL("user32.dll")
	enumWindows  = user32.NewProc("EnumWindows")
	isVisible    = user32.NewProc("IsWindowVisible")
	titleLen     = user32.NewProc("GetWindowTextLengthW")
	windowThread = user32.NewProc("GetWindowThreadProcessId")
)

// Программы самой Windows и служебные: выбирать их незачем.
var hidden = map[string]bool{"explorer.exe": true, "applicationframehost.exe": true, "textinputhost.exe": true,
	"systemsettings.exe": true, "cmd.exe": true, "powershell.exe": true, "conhost.exe": true, "control.exe": true, "mmc.exe": true,
	"rundll32.exe": true, "msiexec.exe": true, "notepad.exe": true, "taskmgr.exe": true, "regedit.exe": true, "shellexperiencehost.exe": true,
	"searchhost.exe": true, "startmenuexperiencehost.exe": true, "lockapp.exe": true, "zapretvpn.exe": true, "zapretautopilot.exe": true,
	"mihomo.exe": true, "charmap.exe": true, "magnify.exe": true, "narrator.exe": true, "osk.exe": true, "wscript.exe": true, "hh.exe": true}

func skip(exe string) bool {
	l := strings.ToLower(exe)
	return hidden[l] || strings.Contains(l, "uninst") || strings.HasPrefix(l, "unins") || strings.Contains(l, "setup")
}

// List собирает программы из меню «Пуск» и открытые окна.
func List() ([]App, error) {
	var as []App
	for _, d := range []string{filepath.Join(os.Getenv("ProgramData"), `Microsoft\Windows\Start Menu\Programs`),
		filepath.Join(os.Getenv("APPDATA"), `Microsoft\Windows\Start Menu\Programs`),
		filepath.Join(os.Getenv("PUBLIC"), "Desktop"), filepath.Join(os.Getenv("USERPROFILE"), "Desktop")} {
		filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() || !strings.EqualFold(filepath.Ext(p), ".lnk") {
				return nil
			}
			if fi, err := e.Info(); err != nil || fi.Size() > 1<<20 {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			if exe := target(b, ansi); exe != "" && !skip(exe) {
				as = append(as, App{ID: exe, Name: strings.TrimSuffix(e.Name(), filepath.Ext(p))})
			}
			return nil
		})
	}
	for _, p := range windowsOpen() {
		if exe := filepath.Base(p); !skip(exe) {
			as = append(as, App{ID: exe, Name: describe(p), Running: true})
		}
	}
	return tidy(as), nil
}

func ansi(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	n, err := windows.MultiByteToWideChar(0, 0, &b[0], int32(len(b)), nil, 0)
	if err != nil || n <= 0 {
		return string(b)
	}
	u := make([]uint16, n)
	windows.MultiByteToWideChar(0, 0, &b[0], int32(len(b)), &u[0], n)
	return windows.UTF16ToString(u)
}

// Обратный вызов создаётся один раз: Windows не даёт их освобождать.
var (
	found  map[uint32]bool
	onWind = syscall.NewCallback(func(h, _ uintptr) uintptr {
		if v, _, _ := isVisible.Call(h); v == 0 {
			return 1
		}
		if n, _, _ := titleLen.Call(h); n == 0 {
			return 1
		}
		var pid uint32
		windowThread.Call(h, uintptr(unsafe.Pointer(&pid)))
		found[pid] = true
		return 1
	})
	one = make(chan struct{}, 1)
)

// windowsOpen отдаёт пути программ, у которых есть окно.
func windowsOpen() (out []string) {
	one <- struct{}{}
	defer func() { <-one }()
	found = map[uint32]bool{}
	enumWindows.Call(onWind, 0)
	for pid := range found {
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
		if err != nil {
			continue
		}
		b := make([]uint16, 1024)
		n := uint32(len(b))
		if windows.QueryFullProcessImageName(h, 0, &b[0], &n) == nil {
			out = append(out, windows.UTF16ToString(b[:n]))
		}
		windows.CloseHandle(h)
	}
	return
}

// describe отдаёт название программы из её файла.
func describe(p string) string {
	base := strings.TrimSuffix(filepath.Base(p), filepath.Ext(p))
	n, err := windows.GetFileVersionInfoSize(p, nil)
	if err != nil || n == 0 {
		return base
	}
	b := make([]byte, n)
	if windows.GetFileVersionInfo(p, 0, n, unsafe.Pointer(&b[0])) != nil {
		return base
	}
	var tr *[2]uint16
	var l uint32
	if windows.VerQueryValue(unsafe.Pointer(&b[0]), `\VarFileInfo\Translation`, unsafe.Pointer(&tr), &l) != nil || l < 4 {
		return base
	}
	const hex = "0123456789abcdef"
	code := ""
	for _, v := range tr {
		code += string([]byte{hex[v>>12], hex[v>>8&15], hex[v>>4&15], hex[v&15]})
	}
	var s *uint16
	if windows.VerQueryValue(unsafe.Pointer(&b[0]), `\StringFileInfo\`+code+`\FileDescription`, unsafe.Pointer(&s), &l) != nil || l == 0 {
		return base
	}
	if d := strings.TrimSpace(windows.UTF16PtrToString(s)); d != "" {
		return d
	}
	return base
}
