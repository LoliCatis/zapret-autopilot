package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"zapret-autopilot/selfup"
	"zapret-autopilot/winsys"
)

// Обновление самого автопилота. Три значения ниже подменяет только сборка для
// проверки, снаружи на них не повлиять.
var (
	selfAPI  = "https://api.github.com/repos/LoliCatis/zapret-autopilot/releases?per_page=30"
	selfBase = "https://github.com/LoliCatis/zapret-autopilot/releases/download/"
	selfKey  = "CoPIvemeIRtf1RWIzHjbzJ06fpWMnZ5OJl5gT8GU1oI="
)

// okEnv передаёт новой версии файл, которым она скажет «я запустилась».
const okEnv = "ZAPRET_AUTOPILOT_OK"

var startWait = time.Minute // сколько ждать новую версию; в тестах короче

var errMoved = errors.New("работает новая версия")

// freshSelf это проверенная новая версия, которая уже лежит рядом с текущей.
type freshSelf struct {
	version string
	swap    *selfup.Swap
}

func selfClient() *selfup.Client {
	return &selfup.Client{HTTP: &http.Client{Timeout: 5 * time.Minute}, API: selfAPI, Base: selfBase, Key: selfKey}
}

// myPath запоминается при запуске: после замены файл называется иначе.
var myPath, _ = os.Executable()

// selfNews это строка про обновление для меню.
func selfNews(ctx context.Context) string {
	in, ok, err := selfClient().Find(ctx, version)
	switch {
	case err != nil:
		return "Обновление автопилота проверить не удалось, работаю как есть"
	case ok:
		return "Вышел автопилот " + in.Version + ", поставить: пункт 7"
	}
	return ""
}

// selftest запускает старая версия, чтобы узнать, жива ли новая: та ли это
// версия и читает ли она память программы. Ничего не меняет.
func selftest() error {
	b, err := os.ReadFile(filepath.Join(os.Getenv("ProgramFiles"), "ZapretAutopilot", "state.json"))
	if err == nil {
		err = json.Unmarshal(b, &State{})
	} else if os.IsNotExist(err) {
		err = nil
	}
	if err == nil {
		fmt.Println("ZapretAutopilot", version)
	}
	return err
}

// confirm говорит прежней версии, что эта запустилась.
func confirm() {
	if p := os.Getenv(okEnv); p != "" {
		os.WriteFile(p, []byte(version), 0o644)
		os.Unsetenv(okEnv)
	}
}

// getSelf скачивает новую версию, проверяет подпись, пробует запустить и кладёт
// рядом с текущей. Обход всё это время работает.
func (a *app) getSelf(ctx context.Context, in selfup.Info) error {
	a.say("Скачиваю автопилот %s", in.Version)
	dir := filepath.Join(a.root, "update") // сюда пишет только администратор
	defer os.RemoveAll(dir)
	exe, err := selfClient().Fetch(ctx, in, dir)
	if err != nil {
		return err
	}
	tctx, cancel := context.WithTimeout(ctx, startWait)
	defer cancel()
	out, err := exec.CommandContext(tctx, exe, "selftest").CombinedOutput()
	if err != nil || string(bytes.TrimSpace(out)) != "ZapretAutopilot "+in.Version {
		return fmt.Errorf("новая версия не запускается (%v %s)", err, strings.TrimSpace(string(out)))
	}
	sw, err := selfup.Prepare(myPath, exe, version)
	if err != nil {
		return fmt.Errorf("рядом с программой не записать новую версию: %w", err)
	}
	a.fresh = &freshSelf{in.Version, sw}
	a.say("Подпись автопилота %s сошлась", in.Version)
	return nil
}

// selfAuto ищет обновление во время работы. true: новая версия готова, и
// автопилот останавливается, чтобы уступить ей место.
func (a *app) selfAuto(ctx context.Context) bool {
	if a.stop == nil {
		return false
	}
	in, ok, err := selfClient().Find(ctx, version)
	if err != nil {
		a.say("Обновление автопилота проверить не удалось: %v. Работаю дальше", err)
		return false
	}
	if !ok || in.Version == a.st.SelfRejected {
		return false
	}
	if err := a.getSelf(ctx, in); err != nil {
		if ctx.Err() == nil {
			a.say("Автопилот %s не поставила: %v. Работаю дальше", in.Version, err)
		}
		return false
	}
	a.stop()
	return true
}

// work держит автопилот включённым и меняет его на новую версию, когда та готова.
func (a *app) work(ctx context.Context) error {
	for {
		rctx, cancel := context.WithCancel(ctx)
		a.stop = cancel
		err := a.withEngine(rctx, func() error { return a.autopilot(rctx) })
		cancel()
		if a.fresh == nil {
			return err
		}
		if ctx.Err() != nil { // человек закрывает программу, поставим в другой раз
			a.fresh.swap.Cancel()
			return err
		}
		f := a.fresh
		a.fresh = nil
		err = a.handOver(ctx, f)
		if err == nil {
			return errMoved
		}
		if ctx.Err() != nil {
			return nil
		}
		a.st.SelfRejected = f.version
		a.save()
		a.say("Автопилот %s не заработал (%v). Остаюсь на %s", f.version, err, version)
	}
}

// handOver ставит новую версию и ждёт, пока она скажет, что запустилась.
// Не дождалась: возвращает прежнюю. Движок к этому времени остановлен.
func (a *app) handOver(ctx context.Context, f *freshSelf) error {
	if err := f.swap.Do(); err != nil {
		return err
	}
	a.say("Запускаю автопилот %s. Прежний остался рядом: %s", f.version, f.swap.Old())
	a.save()
	ok := filepath.Join(a.root, "started.ok")
	os.Remove(ok)
	defer os.Remove(ok)
	a.logf.Close()
	a.free()

	err := launch(ctx, ok)
	if err == nil {
		return nil
	}
	err = errors.Join(err, f.swap.Undo())
	return errors.Join(err, a.reopen())
}

func launch(ctx context.Context, ok string) error {
	c := exec.Command(myPath, "run")
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	c.Env = append(os.Environ(), okEnv+"="+ok)
	if err := c.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	end := time.After(startWait)
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case err := <-done:
			return fmt.Errorf("закрылся сразу: %v", err)
		case <-end:
			c.Process.Kill()
			<-done
			return errors.New("не ответил вовремя")
		case <-ctx.Done():
			return nil // окно закрывают, новая версия закроется сама
		case <-t.C:
			if _, err := os.Stat(ok); err == nil {
				return nil
			}
		}
	}
}

// reopen возвращает прежней версии память, журнал и место единственной копии.
func (a *app) reopen() error {
	b, err := open()
	if err != nil {
		return err
	}
	a.st, a.logf = b.st, b.logf
	free, ok := winsys.OneCopy()
	if !ok {
		return errors.New("автопилот уже открыт в другом окне")
	}
	a.free = free
	return nil
}

// selfNow это пункт 7: поставить новую версию по просьбе человека.
func (a *app) selfNow(ctx context.Context) error {
	fmt.Println("  Спрашиваю у GitHub, нет ли новой версии...")
	in, ok, err := selfClient().Find(ctx, version)
	if err != nil {
		return fmt.Errorf("обновление проверить не удалось: %w. Автопилот %s работает как раньше", err, version)
	}
	if !ok {
		a.say("Стоит последняя версия: %s", version)
		return nil
	}
	if err := a.getSelf(ctx, in); err != nil {
		return err
	}
	if err := a.fresh.swap.Do(); err != nil {
		return err
	}
	a.st.SelfRejected = ""
	a.save()
	a.say("Поставлен автопилот %s. Настройки и стратегия на месте. Прежний остался рядом: %s", in.Version, a.fresh.swap.Old())
	fmt.Println("\n  Закрой окно с меню и открой программу заново.")
	return nil
}
