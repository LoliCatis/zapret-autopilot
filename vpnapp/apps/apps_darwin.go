package apps

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// List ищет программы в обычных папках и среди запущенных.
func List() ([]App, error) {
	home, _ := os.UserHomeDir()
	out, _ := exec.Command("/bin/ps", "-axo", "comm=").Output()
	run := map[string]bool{}
	for _, l := range strings.Split(string(out), "\n") {
		if i := strings.Index(l, ".app/"); i > 0 {
			run[l[:i+4]] = true
		}
	}
	var as []App
	add := func(dir string) {
		as = append(as, App{ID: dir, Name: strings.TrimSuffix(filepath.Base(dir), ".app"), Running: run[dir]})
	}
	for _, d := range []string{"/Applications", filepath.Join(home, "Applications"), "/Applications/Utilities"} {
		es, _ := os.ReadDir(d)
		for _, e := range es {
			p := filepath.Join(d, e.Name())
			if strings.HasSuffix(e.Name(), ".app") {
				if real, err := filepath.EvalSymlinks(p); err == nil { // Safari лежит по ссылке
					p = real
				}
				add(p)
			} else if e.IsDir() { // Adobe и подобные кладут программы в свою папку
				in, _ := filepath.Glob(filepath.Join(p, "*.app"))
				for _, x := range in {
					add(x)
				}
			}
		}
	}
	for _, p := range []string{"/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app"} {
		if _, err := os.Stat(p); err == nil {
			add(p)
		}
	}
	for p := range run {
		if !strings.HasPrefix(p, "/System/") && !strings.HasPrefix(p, "/Library/") {
			add(p)
		}
	}
	return tidy(as), nil
}
