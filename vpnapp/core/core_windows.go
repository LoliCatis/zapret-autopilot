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

	"zapret-autopilot/flowseal"
	"zapret-autopilot/pilot"
	"zapret-autopilot/probe"
	"zapret-autopilot/release"
	"zapret-autopilot/winsys"

	"zapretvpn/engine"
	"zapretvpn/netif"
)

const (
	relayed    = false // на Windows настоящий запрет, движок ему не нужен
	keepEngine = false
	tunName    = "ZapretVPN"
)

// Root это папка программы: писать туда может только администратор, потому
// что оттуда запускаются движки с его правами.
func Root() (string, error) {
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		return "", errors.New("не нашла папку Program Files")
	}
	return filepath.Join(pf, "ZapretVPN"), nil
}

func (c *Core) relay() (*engine.Relay, error) { return nil, nil }
func (c *Core) closeRelay()                   {}

func foreign() string {
	if v := winsys.VPN(); v != tunName {
		return v
	}
	return ""
}

func launch(_ context.Context, dir, exe, _ string, idle []byte) (*running, error) {
	run := filepath.Join(dir, "vpn", "run")
	if err := os.MkdirAll(run, 0o755); err != nil {
		return nil, err
	}
	lf, err := os.Create(filepath.Join(dir, "engine.log"))
	if err != nil {
		return nil, err
	}
	defer lf.Close()
	cmd := exec.Command(exe, "-d", run, "-f", "-")
	cmd.Dir, cmd.Stdin, cmd.Stdout, cmd.Stderr = run, bytes.NewReader(idle), lf, lf
	t, err := winsys.StartTied(cmd)
	if err != nil {
		return nil, fmt.Errorf("движок VPN не запустился: %w", err)
	}
	return &running{alive: t.Alive, stop: func() error {
		err := t.Stop()
		flushDNS() // программы могли запомнить выдуманные адреса
		return err
	}}, nil
}

func flushDNS() {
	c := exec.Command("ipconfig.exe", "/flushdns")
	c.SysProcAttr = hide()
	c.Run()
}

// only говорит запрету: только настоящая карта, и не трогать сервер VPN.
func only(card int, servers []string) string {
	f := []string{fmt.Sprintf("ifIdx == %d", card)}
	for _, s := range servers {
		// «ipv6 or»: у пакета другого вида такого адреса нет, и проверка
		// иначе выбросила бы его.
		if strings.Contains(s, ":") {
			f = append(f, fmt.Sprintf("(ip or (ipv6.SrcAddr != %s and ipv6.DstAddr != %s))", s, s))
		} else {
			f = append(f, fmt.Sprintf("(ipv6 or (ip.SrcAddr != %s and ip.DstAddr != %s))", s, s))
		}
	}
	return strings.Join(f, " and ")
}

var games = []string{"cs2.exe", "csgo.exe", "dota2.exe", "RobloxPlayerBeta.exe", "javaw.exe", "GTA5.exe",
	"VALORANT-Win64-Shipping.exe", "FortniteClient-Win64-Shipping.exe", "r5apex.exe", "TslGame.exe", "RustClient.exe",
	"EscapeFromTarkov.exe", "Overwatch.exe", "cod.exe", "RainbowSix.exe", "DayZ_x64.exe", "GenshinImpact.exe", "The Forge.exe"}

func (c *Core) relDir(v string) string { return filepath.Join(c.Dir, "releases", v) }

func (c *Core) tools(ctx context.Context, card netif.Card, servers []string) (tools, error) {
	if _, run := winsys.ServiceRunning("zapret"); run {
		return tools{}, errors.New("работает служба zapret от Flowseal. Убери её через service.bat, пункт Remove Services")
	}
	if o := winsys.Others(); len(o) > 0 {
		return tools{}, fmt.Errorf("уже открыт другой обход: %s. Закрой его", strings.Join(o, ", "))
	}
	rc := release.NewClient()
	if exe, err := os.Executable(); err == nil {
		rc.Local = filepath.Dir(exe)
	}
	c.mu.Lock()
	ver := c.st.Release
	c.mu.Unlock()
	if ver != "" {
		if _, _, err := flowseal.Load(c.relDir(ver)); err != nil {
			c.Log("Файлы запрета испорчены, скачиваю заново")
			os.RemoveAll(c.relDir(ver))
			ver = ""
		}
	}
	if ver == "" {
		c.zapret(func(z *ZapretState) { z.Text = "Скачиваю запрет" })
		in, err := rc.Latest(ctx)
		if err != nil {
			return tools{}, err
		}
		if err := c.getRelease(ctx, rc, in, ""); err != nil {
			return tools{}, err
		}
		ver = in.Version
		c.setRelease(ver)
		c.Log("Запрет %s скачан, сумма совпала с GitHub", ver)
	}
	if _, err := rc.Trust(ctx, c.relDir(ver), nil); err != nil {
		return tools{}, err
	}
	list, bad, err := flowseal.Load(c.relDir(ver))
	if err != nil {
		return tools{}, err
	}
	for n, e := range bad {
		c.Log("Метод %s пропускаю: %v", n, e)
	}
	if ts, err := winsys.Timestamps(); err == nil && ts != "enabled" {
		c.mu.Lock()
		if c.st.Timestamps == "" {
			c.st.Timestamps = ts
			c.saveLocked()
		}
		c.mu.Unlock()
		if err := winsys.SetTimestamps("enabled"); err != nil {
			c.Log("Метки времени TCP не включились (%v), часть методов может не сработать", err)
		}
	}
	e := &winsys.Engine{LogDir: c.Dir, Only: only(card.Index, servers)}
	return tools{list: list, eng: e,
		world: &winsys.World{Games: games, Own: tunName, Out: func(string) {}},
		p:     &probe.Prober{Resolve: c.resolve, Control: card.Control},
		every: func(ctx context.Context, p *pilot.Pilot) { c.update(ctx, rc, p) },
		close: func() {
			e.StopProbe()
			if err := e.StopMain(); err != nil {
				c.Log("%v", err)
			}
			if err := e.UnloadDriver(); err != nil {
				c.Log("Драйвер WinDivert не выгрузился: %v. Перед FACEIT перезагрузи ПК", err)
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.st.Timestamps != "" && winsys.SetTimestamps(c.st.Timestamps) == nil {
				c.st.Timestamps = ""
				c.saveLocked()
			}
		}}, nil
}

func (c *Core) setRelease(v string) { c.mu.Lock(); c.st.Release = v; c.saveLocked(); c.mu.Unlock() }

// getRelease скачивает и проверяет релиз. Непроверенный не остаётся.
func (c *Core) getRelease(ctx context.Context, rc *release.Client, in release.Info, old string) error {
	dir := c.relDir(in.Version)
	os.RemoveAll(dir)
	if err := rc.Fetch(ctx, in, dir); err != nil {
		return fmt.Errorf("запрет не скачался: %w", err)
	}
	_, err := rc.Trust(ctx, dir, nil)
	if err == nil {
		if old != "" {
			err = flowseal.CopyUserLists(c.relDir(old), dir)
		} else {
			err = flowseal.EnsureUserLists(dir)
		}
	}
	if err == nil {
		_, _, err = flowseal.Load(dir)
	}
	if err != nil {
		os.RemoveAll(dir)
	}
	return err
}

// update ставит новый релиз запрета, только если он не хуже прежнего.
func (c *Core) update(ctx context.Context, rc *release.Client, p *pilot.Pilot) {
	c.mu.Lock()
	old := c.st.Release
	c.mu.Unlock()
	in, err := rc.Latest(ctx)
	if err != nil || !release.Newer(in.Version, old) || time.Since(in.Published) < release.MinAge || c.rejected == in.Version {
		return
	}
	if err := c.getRelease(ctx, rc, in, old); err != nil {
		c.Log("Обновление запрета %s не поставила: %v", in.Version, err)
		return
	}
	fresh, _, err := flowseal.Load(c.relDir(in.Version))
	if err != nil {
		return
	}
	c.Log("Проверяю запрет %s рядом со старым", in.Version)
	ok, err := p.TryUpdate(ctx, fresh)
	switch {
	case err != nil:
		c.Log("Проверка запрета %s прервалась, повторю позже", in.Version)
	case !ok:
		c.rejected = in.Version
		c.Log("Запрет %s работает хуже, остаюсь на %s", in.Version, old)
		os.RemoveAll(c.relDir(in.Version))
	default:
		c.setRelease(in.Version)
		c.Log("Обновила запрет: %s вместо %s", in.Version, old)
	}
}
