package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	keepEngine = true // иначе пароль спрашивался бы при каждом включении
	tunName    = ""   // имя туннеля на Маке выбирает система
)

// Root это папка программы у пользователя.
func Root() (string, error) {
	d, err := os.UserConfigDir()
	return filepath.Join(d, "ZapretVPN"), err
}

// foreign: если главный выход в интернет уже идёт через туннель, это чужой VPN.
func foreign() string {
	for _, ip := range []string{"142.250.74.46", "162.159.135.232"} {
		out, _ := exec.Command("/sbin/route", "-n", "get", ip).Output()
		for _, l := range strings.Split(string(out), "\n") {
			if _, v, ok := strings.Cut(l, "interface: "); ok && (strings.HasPrefix(v, "utun") || strings.HasPrefix(v, "ppp") || strings.HasPrefix(v, "ipsec")) {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}

func sh(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// Туннель на Маке может открыть только администратор. Движок копируется в
// папку, куда обычная программа писать не может, и сумма сверяется уже там:
// подменить его между проверкой и запуском нельзя.
const rootScript = `set -e
D='/Library/Application Support/ZapretVPN'
mkdir -p "$D"; chown root:wheel "$D"; chmod 755 "$D"
cp "$SRC" "$D/core.new"; chown root:wheel "$D/core.new"; chmod 755 "$D/core.new"
[ "$(/usr/bin/shasum -a 256 "$D/core.new" | cut -c1-64)" = "$SUM" ]
mv -f "$D/core.new" "$D/zapretvpn-core"
mkdir -p "$D/run"; chmod 700 "$D/run"
cp "$CFG" "$D/run/config.yaml"; chmod 600 "$D/run/config.yaml"
( set +e
"$D/zapretvpn-core" -d "$D/run" >"$D/engine.log" 2>&1 </dev/null &
M=$!
while kill -0 "$APP" 2>/dev/null && kill -0 $M 2>/dev/null && [ ! -e "$STOP" ]; do sleep 1; done
kill $M 2>/dev/null; wait $M 2>/dev/null
rm -f "$D/run/config.yaml"
/usr/bin/dscacheutil -flushcache; /usr/bin/killall -HUP mDNSResponder ) >/dev/null 2>&1 </dev/null &
echo started`

func launch(ctx context.Context, dir, exe, sum string, idle []byte) (*running, error) {
	tmp, err := os.MkdirTemp(dir, "start-")
	if err != nil {
		return nil, err
	}
	cfg, stop := filepath.Join(tmp, "idle.yaml"), filepath.Join(tmp, "stop")
	if err := os.WriteFile(cfg, idle, 0o600); err != nil {
		return nil, err
	}
	script := fmt.Sprintf("SRC=%s\nSUM=%s\nCFG=%s\nSTOP=%s\nAPP=%d\n%s", sh(exe), sh(sum), sh(cfg), sh(stop), os.Getpid(), rootScript)
	as := `do shell script "` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(script) +
		`" with prompt "ZapretVPN включает туннель VPN." with administrator privileges`
	cmd := exec.CommandContext(ctx, "/usr/bin/osascript", "-")
	cmd.Stdin = strings.NewReader(as)
	out, err := cmd.CombinedOutput()
	os.Remove(cfg)
	if err != nil {
		os.RemoveAll(tmp)
		if bytes.Contains(out, []byte("-128")) {
			return nil, errDenied
		}
		return nil, errors.New("движок VPN не запустился с правами администратора")
	}
	// Процесс чужой (root), поэтому видно только, что он есть.
	alive := func() bool {
		return exec.Command("/usr/bin/pgrep", "-x", "zapretvpn-core").Run() == nil
	}
	return &running{alive: alive, stop: func() error {
		defer os.RemoveAll(tmp)
		if err := os.WriteFile(stop, nil, 0o600); err != nil {
			return err
		}
		for range 50 {
			if !alive() {
				return nil
			}
			time.Sleep(200 * time.Millisecond)
		}
		return errors.New("он не ответил за 10 секунд")
	}}, nil
}
