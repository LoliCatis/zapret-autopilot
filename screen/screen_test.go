package screen

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"zapret-autopilot/pilot"
	"zapret-autopilot/probe"
)

func report(bad ...string) probe.Report {
	r := probe.Report{}
	for _, n := range probe.All {
		r[n] = probe.Check{OK: true, Ms: 120}
	}
	for _, n := range bad {
		r[n] = probe.Check{Detail: "не ответил вовремя"}
	}
	return r
}

// scene прогоняет весь перебор и отдаёт то, что увидит человек.
func scene(color bool) string {
	var b bytes.Buffer
	s := &Screen{W: &b, Color: color, Console: color}
	s.Menu(Status{Version: "0.2", Zapret: "2.0.0", Strategy: "general (ALT2)", Note: "Такого номера нет"})
	s.Mark(true, "VPN не включён")
	s.Mark(false, "Включён прокси")
	base := report(probe.YTWeb, probe.Steam)
	for _, e := range []pilot.Event{
		{Stage: pilot.Testing, N: 1, Of: 3, Name: "general"},
		{Stage: pilot.Tested, N: 1, Of: 3, Name: "general", Report: report(probe.YTWeb, probe.YTQuic, probe.Steam), Bad: []string{probe.YTWeb}},
		{Stage: pilot.Testing, N: 2, Of: 3, Name: "general (ALT2)"},
		{Stage: pilot.Tested, N: 2, Of: 3, Name: "general (ALT2)", Report: report()},
		{Stage: pilot.Testing, N: 3, Of: 3, Name: "general (EXP)"},
		{Stage: pilot.Tested, N: 3, Of: 3, Name: "general (EXP)", Err: errors.New(strings.Repeat("очень длинная причина ", 10))},
		{Stage: pilot.Final, N: 1, Of: 1, Name: "general (ALT2)"},
		{Stage: pilot.FinalTry, Try: 2, Tries: 5, Bad: []string{probe.DCGate}},
		{Stage: pilot.FinalTry, Try: 3, Tries: 5},
		{Stage: pilot.FinalDone, Tries: 5, Score: pilot.Score{Passed: 4, KBps: 5000}},
	} {
		s.Show(e, base)
	}
	s.Summary([]pilot.Score{{Name: "general (ALT2)", Passed: 4}}, 5, "general (ALT2)")
	return b.String()
}

func TestPlainIsReadable(t *testing.T) {
	out := scene(false)
	t.Log("\n" + out)
	if strings.Contains(out, "\x1b") {
		t.Error("управляющие коды на старой консоли")
	}
	for _, want := range []string{"1. Проверить ПК", "7. Обновить автопилот", "0. Выход", "Такого номера нет",
		"[1/3] general", "НЕ ОТКРЫЛОСЬ   не ответил вовремя\n", "НЕ ОТКРЫЛОСЬ   не ответил вовремя (не обязательно)",
		"Открылось 4 из 7", "НЕ ЗАПУСТИЛАСЬ", "НЕ ОТКРЫЛОСЬ: Discord, чат", "ОТКРЫЛОСЬ ВСЁ",
		"открылось 7 из 7, годится, финал 4 из 5", "Лучшая стратегия: general (ALT2)"} {
		if !strings.Contains(out, want) {
			t.Errorf("нет %q", want)
		}
	}
	for _, l := range strings.Split(out, "\n") {
		if utf8.RuneCountInString(l) > 79 {
			t.Errorf("строка не влезет в окно: %q", l)
		}
	}
}

func TestMenuClearsScreen(t *testing.T) {
	out := scene(true)
	if !strings.HasPrefix(out, "\x1b[2J\x1b[3J\x1b[H") {
		t.Error("экран не почищен")
	}
	if !strings.Contains(out, "\x1b[32mОТКРЫЛОСЬ") || !strings.Contains(out, "\x1b[31mНЕ ОТКРЫЛОСЬ") || !strings.Contains(out, "\x1b[33mНЕ ОТКРЫЛОСЬ") {
		t.Error("нет цвета")
	}
	cleared := 0
	s := &Screen{W: &bytes.Buffer{}, Console: true, OldCls: func() { cleared++ }}
	s.Menu(Status{Version: "0.2"})
	if cleared != 1 {
		t.Error("старая консоль не почищена")
	}
}
