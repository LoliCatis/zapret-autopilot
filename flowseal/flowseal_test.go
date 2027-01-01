package flowseal

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Настоящие релизы: FLOWSEAL_DIRS=путь1:путь2
func TestRealReleases(t *testing.T) {
	dirs := os.Getenv("FLOWSEAL_DIRS")
	if dirs == "" {
		t.Skip("FLOWSEAL_DIRS не задан")
	}
	for _, d := range strings.Split(dirs, ":") {
		s, bad, err := Load(d)
		if err != nil || len(bad) > 0 {
			t.Fatalf("%s: %v %v", d, err, bad)
		}
		if len(s) != 24 {
			t.Fatalf("%s: стратегий %d", d, len(s))
		}
		if s[0].Name != "general" && s[0].Name != "general (ALT)" {
			t.Errorf("первая %q", s[0].Name)
		}
		for _, x := range s {
			if strings.Contains(x.Args, "%") || strings.Contains(x.Args, "^") {
				t.Errorf("%s: остались символы bat", x.Name)
			}
			if !strings.Contains(x.Args, "--name=GooglevideoWS") {
				t.Errorf("%s: нет профиля YouTube WS", x.Name)
			}
		}
	}
}

func fake(t *testing.T) string {
	d := t.TempDir()
	for _, p := range []string{"bin", "lists", "lua"} {
		os.MkdirAll(filepath.Join(d, p), 0o755)
	}
	os.WriteFile(filepath.Join(d, "lists", "a.txt"), nil, 0o644)
	return d
}

func TestValidateRejects(t *testing.T) {
	d := fake(t)
	ok := `--wf-tcp-out=443 --hostlist="..\lists\a.txt" --name="Domain TLS"`
	if err := Validate(d, ok); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`--wf-tcp-out=443 --debug=@C:\x`,
		`--wf-tcp-out=443 --hostlist="..\..\..\secret.txt"`,
		`--wf-tcp-out=443 --hostlist="C:\secret.txt"`,
		`--wf-tcp-out=443 --hostlist="..\lists\none.txt"`,
		`--wf-tcp-out=443 & calc.exe`,
		`--wf-tcp-out=443 --name="x`,
		`--name=x`,
	} {
		if Validate(d, bad) == nil {
			t.Errorf("пропустила %s", bad)
		}
	}
}

func TestParse(t *testing.T) {
	bat := "@echo off\r\ncall service.bat x\r\nstart \"z\" /min \"%BIN%winws2.exe\" --wf-tcp-out=443 ^\r\n\r\n--name=\"A B\" ^\r\n--new\r\necho end\r\n"
	got, err := Parse(bat, map[string]string{"bin": `.\`})
	if err != nil || got != `--wf-tcp-out=443 --name="A B" --new` {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := Parse(strings.Replace(bat, "--new", "%Nope%", 1), nil); err == nil {
		t.Error("незнакомая переменная прошла")
	}
	if _, err := Parse("echo hi", nil); err == nil {
		t.Error("пустой bat прошёл")
	}
}
