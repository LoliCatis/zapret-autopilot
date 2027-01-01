// Package screen рисует меню и результаты проверок в консоли. Цвет только
// помогает: всё важное написано и словами, на старой консоли останется текст.
package screen

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"zapret-autopilot/pilot"
	"zapret-autopilot/probe"
)

const (
	green  = "32"
	yellow = "33"
	red    = "31"
	cyan   = "36"
	gray   = "90"

	width = 78 // обычное окно 80 знаков, строка не должна переноситься
)

// Screen это окно консоли.
type Screen struct {
	W       io.Writer
	Color   bool   // консоль понимает управляющие коды
	Console bool   // это окно, а не файл
	OldCls  func() // очистка для старой консоли

	results []pilot.Event
	waiting bool
}

func (s *Screen) paint(color, t string) string {
	if !s.Color {
		return t
	}
	return "\x1b[" + color + "m" + t + "\x1b[0m"
}

func (s *Screen) line(f string, a ...any) { fmt.Fprintf(s.W, f+"\n", a...) }

// Clear чистит окно вместе с тем, что уехало вверх.
func (s *Screen) Clear() {
	switch {
	case !s.Console:
	case s.Color:
		fmt.Fprint(s.W, "\x1b[2J\x1b[3J\x1b[H")
	case s.OldCls != nil:
		s.OldCls()
	}
}

// Title чистит окно и пишет, чем оно занято.
func (s *Screen) Title(t string) {
	s.Clear()
	if s.Console && s.Color {
		fmt.Fprintf(s.W, "\x1b]0;%s\x07", t)
	}
	s.line("")
	s.line("  %s", s.paint(cyan, strings.ToUpper(t)))
	s.line("  %s", rule(40))
	s.line("")
}

func rule(n int) string { return strings.Repeat("-", n) }

func pad(t string, n int) string {
	return t + strings.Repeat(" ", max(0, n-utf8.RuneCountInString(t)))
}

func cut(t string, n int) string {
	r := []rune(t)
	if len(r) <= n {
		return t
	}
	return string(r[:max(0, n-3)]) + "..."
}

// Status это то, что видно в шапке меню.
type Status struct {
	Version  string // автопилота
	Zapret   string // версия zapret, пусто: не установлен
	Strategy string
	Update   string // строка про обновление автопилота
	Note     string // что случилось после прошлого выбора
}

// Menu рисует меню на чистом экране.
func (s *Screen) Menu(st Status) {
	s.Clear()
	s.line("")
	s.line("  %s", s.paint(cyan, "АВТОПИЛОТ ДЛЯ ZAPRET v"+st.Version))
	install := "Установить zapret"
	switch {
	case st.Zapret == "":
		s.line("  %s", s.paint(yellow, "zapret не установлен"))
	case st.Strategy == "":
		install = "Обновить zapret"
		s.line("  zapret %s, %s", st.Zapret, s.paint(yellow, "стратегия не выбрана"))
	default:
		install = "Обновить zapret"
		s.line("  zapret %s, стратегия: %s", st.Zapret, s.paint(green, cut(st.Strategy, 40)))
	}
	if st.Update != "" {
		s.line("  %s", s.paint(yellow, cut(st.Update, width-2)))
	}
	s.line("  %s", rule(40))
	part := func(t string, items ...string) {
		s.line("")
		s.line("  %s", s.paint(gray, ":: "+t))
		for _, i := range items {
			s.line("     %s", i)
		}
	}
	part("ПРОВЕРКА", "1. Проверить ПК              (ничего не меняет)")
	part("ZAPRET", "2. "+install, "3. Найти лучшую стратегию", "4. Проба: мешает ли перебор рабочей связи")
	part("АВТОПИЛОТ", "5. Включить автопилот", "6. Удалить всё, что поставила программа", "7. Обновить автопилот")
	s.line("")
	s.line("  %s", rule(40))
	s.line("     0. Выход")
	s.line("")
	if st.Note != "" {
		s.line("  %s", s.paint(yellow, st.Note))
		s.line("")
	}
}

// Mark печатает строку проверки ПК.
func (s *Screen) Mark(ok bool, t string) {
	if ok {
		s.line("  %s %s", s.paint(green, "[ок]"), t)
	} else {
		s.line("  %s  %s", s.paint(yellow, "[!]"), t)
	}
}

// Head печатает подзаголовок, как в тестах zapret.
func (s *Screen) Head(t string) {
	s.line("")
	s.line("%s", s.paint(gray, rule(60)))
	s.line("  %s", s.paint(yellow, cut(t, width-2)))
	s.line("%s", s.paint(gray, rule(60)))
}

// Wait пишет, что идёт проверка. Следующая строка встанет на её место.
func (s *Screen) Wait(t string) {
	if s.Console && s.Color {
		fmt.Fprintf(s.W, "  %s", s.paint(gray, "> "+t))
		s.waiting = true
		return
	}
	s.line("  > %s", t)
}

func (s *Screen) done() {
	if s.waiting {
		fmt.Fprint(s.W, "\r\x1b[K")
		s.waiting = false
	}
}

const (
	opened = "ОТКРЫЛОСЬ"
	closed = "НЕ ОТКРЫЛОСЬ"
)

// Row это одна проверка словами, без цвета. Годится и для отчёта.
func Row(name string, c probe.Check) string {
	a, b, d := rowParts(name, c)
	return strings.TrimRight(a+b+d, " ")
}

func rowParts(name string, c probe.Check) (string, string, string) {
	n := 0
	for _, x := range probe.All {
		n = max(n, utf8.RuneCountInString(x))
	}
	word, detail := opened, fmt.Sprintf("%d мс", c.Ms)
	if !c.OK {
		word, detail = closed, c.Detail
	}
	return pad(name, n+4), pad(word, utf8.RuneCountInString(closed)+3), detail
}

// Report печатает проверки в столбик. need говорит, обязательна ли проверка.
func (s *Screen) Report(r probe.Report, need func(name string) bool) {
	s.done()
	ok := 0
	for _, n := range probe.All {
		c := r[n]
		name, word, detail := rowParts(n, c)
		color := green
		switch {
		case c.OK:
			ok++
		case need(n):
			color = red
		default:
			color = yellow
			detail += " (не обязательно)"
		}
		s.line("  %s%s%s", name, s.paint(color, word), cut(detail, width-2-utf8.RuneCountInString(name+word)))
	}
	s.line("")
	s.line("  Открылось %d из %d", ok, len(probe.All))
}

// Needed: какие проверки обязательны, если без обхода открывалось base.
func Needed(base probe.Report) func(string) bool {
	return func(n string) bool {
		for _, x := range probe.Required {
			if x == n {
				return true
			}
		}
		for _, x := range probe.Regular {
			if x == n {
				return base[n].OK
			}
		}
		return false
	}
}

// Show рисует ход перебора.
func (s *Screen) Show(e pilot.Event, base probe.Report) {
	switch e.Stage {
	case pilot.Testing:
		if e.N == 1 {
			s.results = nil
		}
		s.Head(fmt.Sprintf("[%d/%d] %s", e.N, e.Of, e.Name))
		s.Wait("Проверяю...")
	case pilot.Tested:
		s.results = append(s.results, e)
		if e.Err != nil {
			s.done()
			s.line("  %s: %s", s.paint(red, "НЕ ЗАПУСТИЛАСЬ"), cut(e.Err.Error(), width-18))
			return
		}
		s.Report(e.Report, Needed(base))
	case pilot.Final:
		if e.N == 1 {
			s.line("")
			s.line("  %s", s.paint(cyan, "ФИНАЛ. Проверяю лучшие ещё несколько раз, чтобы не решал случай."))
		}
		s.Head(fmt.Sprintf("[финал %d/%d] %s", e.N, e.Of, e.Name))
		s.line("  %s%s", pad("Попытка 1", 20), s.paint(green, "ОТКРЫЛОСЬ ВСЁ"))
	case pilot.FinalTry:
		s.try(e)
	case pilot.FinalDone:
		s.line("")
		s.line("  Удачных попыток %d из %d, скорость %s", e.Score.Passed, e.Tries, pilot.Speed(e.Score.KBps))
	}
}

func (s *Screen) try(e pilot.Event) {
	head := pad(fmt.Sprintf("Попытка %d из %d", e.Try, e.Tries), 20)
	switch {
	case e.Err != nil:
		s.line("  %s%s", head, s.paint(red, "НЕ ЗАПУСТИЛАСЬ"))
	case len(e.Bad) == 0:
		s.line("  %s%s", head, s.paint(green, "ОТКРЫЛОСЬ ВСЁ"))
	default:
		s.line("  %s%s: %s", head, s.paint(red, closed), strings.Join(e.Bad, "; "))
	}
}

// Summary печатает общий итог перебора и лучшую стратегию.
func (s *Screen) Summary(ranked []pilot.Score, tries int, best string) {
	if len(s.results) == 0 {
		return
	}
	final := map[string]pilot.Score{}
	for _, r := range ranked {
		if r.Passed > 0 {
			final[r.Name] = r
		}
	}
	n := 0
	for _, e := range s.results {
		n = max(n, utf8.RuneCountInString(e.Name))
	}
	s.line("")
	s.line("  %s", s.paint(cyan, "=== ИТОГИ ==="))
	for _, e := range s.results {
		name := pad(e.Name, n+2)
		if e.Err != nil {
			s.line("  %s%s", name, s.paint(red, "не запустилась"))
			continue
		}
		ok := 0
		for _, c := range e.Report {
			if c.OK {
				ok++
			}
		}
		t, color := fmt.Sprintf("открылось %d из %d", ok, len(probe.All)), red
		if len(e.Bad) == 0 {
			t, color = t+", годится", green
		}
		if f, yes := final[e.Name]; yes {
			t += fmt.Sprintf(", финал %d из %d", f.Passed, tries)
		}
		s.line("  %s%s", name, s.paint(color, t))
	}
	s.line("")
	if best != "" {
		s.line("  %s", s.paint(green, "Лучшая стратегия: "+best))
	} else {
		s.line("  %s", s.paint(red, "Подходящей стратегии не нашлось"))
	}
	s.line("")
}
