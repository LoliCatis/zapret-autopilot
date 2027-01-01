// Package flowseal читает стратегии из распакованного релиза Flowseal.
// Файлы .bat никогда не запускаются: из них берётся только команда winws2,
// так же, как это делает метка :service_install в service.bat.
package flowseal

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Strategy это одна стратегия: имя файла и готовые параметры winws2.
type Strategy struct {
	Name string
	Args string
	Dir  string // папка релиза
}

// Порт 12 Flowseal ставит как заглушку, когда Game Filter выключен.
const gameFilterOff = "12"

// Разрешённые параметры winws2. Незнакомый параметр не пропускаем: служба
// работает с правами администратора, а файл пришёл из интернета.
var allowed = set(`wf-tcp-out wf-udp-out wf-tcp-in wf-udp-in wf-tcp-empty
	lua-init lua-desync blob template new import name payload out-range in-range
	filter-tcp filter-udp filter-l7 filter-l3 hostlist hostlist-exclude
	hostlist-domains hostlist-exclude-domains ipset ipset-exclude ipset-ip
	ipset-exclude-ip ipcache-hostname ipcache-lifetime`)

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Fields(s) {
		m[f] = true
	}
	return m
}

// Load читает все стратегии релиза. Вторым значением идут файлы, которые
// прочитать не вышло, с причиной.
func Load(dir string) ([]Strategy, map[string]error, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.bat"))
	if err != nil {
		return nil, nil, err
	}
	svc, err := os.ReadFile(filepath.Join(dir, "service.bat"))
	if err != nil {
		return nil, nil, fmt.Errorf("нет service.bat: %w", err)
	}
	vars, err := youtubeWS(string(svc))
	if err != nil {
		return nil, nil, err
	}
	vars["BIN"], vars["LISTS"], vars["LUA"] = `.\`, `..\lists\`, `..\lua\`
	vars["GameFilter"], vars["GameFilterTCP"], vars["GameFilterUDP"] = gameFilterOff, gameFilterOff, gameFilterOff

	var out []Strategy
	bad := map[string]error{}
	for _, f := range files {
		base := filepath.Base(f)
		if strings.HasPrefix(strings.ToLower(base), "service") {
			continue
		}
		name := strings.TrimSuffix(base, filepath.Ext(base))
		b, err := os.ReadFile(f)
		if err == nil {
			var args string
			if args, err = Parse(string(b), vars); err == nil {
				err = Validate(dir, args)
			}
			if err == nil {
				out = append(out, Strategy{Name: name, Args: args, Dir: dir})
				continue
			}
		}
		bad[name] = err
	}
	sort.Slice(out, func(i, j int) bool { return natural(out[i].Name) < natural(out[j].Name) })
	if len(out) == 0 {
		return nil, bad, fmt.Errorf("ни одна стратегия не прочиталась")
	}
	return out, bad, nil
}

var digits = regexp.MustCompile(`\d+`)

func natural(s string) string {
	return digits.ReplaceAllStringFunc(s, func(d string) string { return fmt.Sprintf("%08s", d) })
}

// Parse вынимает параметры winws2 из текста .bat.
func Parse(bat string, vars map[string]string) (string, error) {
	var parts []string
	state := 0
	for _, line := range strings.Split(strings.ReplaceAll(bat, "\r", ""), "\n") {
		line = strings.TrimLeft(line, " \t")
		if line == "" {
			continue
		}
		if state == 0 {
			if !strings.HasPrefix(strings.ToLower(line), "start ") {
				continue
			}
			i := strings.Index(strings.ToLower(line), `winws2.exe"`)
			if i < 0 {
				continue
			}
			line, state = line[i+len(`winws2.exe"`):], 1
		}
		line = strings.TrimRight(line, " \t")
		more := strings.HasSuffix(line, "^")
		line = strings.TrimSpace(strings.TrimSuffix(line, "^"))
		if line != "" {
			parts = append(parts, line)
		}
		if !more {
			state = 2
			break
		}
	}
	if state != 2 {
		return "", fmt.Errorf("не нашла команду winws2")
	}
	return expand(strings.Join(parts, " "), vars)
}

var varRe = regexp.MustCompile(`%(\w+)%`)

func expand(s string, vars map[string]string) (string, error) {
	var missing string
	s = varRe.ReplaceAllStringFunc(s, func(m string) string {
		for k, v := range vars {
			if strings.EqualFold(k, m[1:len(m)-1]) {
				return v
			}
		}
		missing = m
		return m
	})
	if missing != "" {
		return "", fmt.Errorf("незнакомая переменная %s", missing)
	}
	return strings.Join(strings.Fields(s), " "), nil
}

// Fields делит параметры по пробелам с учётом кавычек, кавычки убирает.
func Fields(s string) ([]string, error) {
	var out []string
	var cur strings.Builder
	in, has := false, false
	for _, r := range s {
		switch {
		case r == '"':
			in, has = !in, true
		case r == ' ' && !in:
			if has {
				out = append(out, cur.String())
				cur.Reset()
				has = false
			}
		default:
			cur.WriteRune(r)
			has = true
		}
	}
	if in {
		return nil, fmt.Errorf("незакрытая кавычка")
	}
	if has {
		out = append(out, cur.String())
	}
	return out, nil
}

var fileOpts = set("hostlist hostlist-exclude ipset ipset-exclude")

// Validate проверяет, что параметры знакомые, а файлы лежат внутри релиза.
func Validate(dir, args string) error {
	fields, err := Fields(args)
	if err != nil {
		return err
	}
	hasFilter := false
	for _, f := range fields {
		if !strings.HasPrefix(f, "--") {
			return fmt.Errorf("лишнее слово %q", f)
		}
		name, val, _ := strings.Cut(f[2:], "=")
		if !allowed[name] {
			return fmt.Errorf("незнакомый параметр --%s", name)
		}
		hasFilter = hasFilter || strings.HasPrefix(name, "wf-")
		var path string
		switch {
		case fileOpts[name]:
			path = strings.TrimPrefix(val, "@")
		case name == "lua-init" && strings.HasPrefix(val, "@"):
			path = val[1:]
		case name == "blob":
			if i := strings.Index(val, ":@"); i >= 0 {
				path = val[i+2:]
			}
		}
		if path == "" {
			continue
		}
		p := filepath.Clean(filepath.Join("bin", strings.ReplaceAll(path, `\`, "/")))
		if !filepath.IsLocal(p) || strings.Contains(path, ":") {
			return fmt.Errorf("файл вне папки zapret: %s", path)
		}
		if strings.HasSuffix(p, "-user.txt") {
			continue // создаём сами
		}
		if _, err := os.Stat(filepath.Join(dir, p)); err != nil {
			return fmt.Errorf("нет файла %s", p)
		}
	}
	if !hasFilter {
		return fmt.Errorf("нет фильтра портов")
	}
	return nil
}

var (
	wsMode = regexp.MustCompile(`(?im)^call :youtube_ws_mode ws-disorder "([^"]*)"\s*$`)
	wsOpts = regexp.MustCompile(`(?im)^set "YoutubeWSOptions=(--.*)"\s*$`)
	wsProf = regexp.MustCompile(`(?im)^set "YoutubeWSProfile=(--.*)"\s*$`)
)

// youtubeWS повторяет :youtube_ws_status с режимом по умолчанию ws-disorder.
func youtubeWS(svc string) (map[string]string, error) {
	svc = strings.ReplaceAll(svc, "\r", "")
	m, o, p := wsMode.FindStringSubmatch(svc), wsOpts.FindStringSubmatch(svc), wsProf.FindStringSubmatch(svc)
	if m == nil || o == nil || p == nil {
		return nil, fmt.Errorf("в service.bat изменился раздел YouTube WS")
	}
	prof, err := expand(p[1], map[string]string{"YoutubeWSActions": m[1]})
	if err != nil {
		return nil, err
	}
	return map[string]string{"YoutubeWSOptions": o[1], "YoutubeWSProfile": prof}, nil
}

// EnsureUserLists создаёт личные списки, как метка :load_user_lists.
func EnsureUserLists(dir string) error {
	for name, text := range map[string]string{
		"ipset-exclude-user.txt": "203.0.113.113/32\r\n",
		"list-general-user.txt":  "# Never leave this file empty\r\ndomain.example.abc\r\n",
		"list-exclude-user.txt":  "domain.example.abc\r\n",
	} {
		p := filepath.Join(dir, "lists", name)
		if _, err := os.Stat(p); err == nil {
			continue
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// CopyUserLists переносит личные списки из старой версии в новую.
func CopyUserLists(from, to string) error {
	files, _ := filepath.Glob(filepath.Join(from, "lists", "*-user.txt"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(to, "lists", filepath.Base(f)), b, 0o644); err != nil {
			return err
		}
	}
	return EnsureUserLists(to)
}
