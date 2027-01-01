// Package apps находит приложения на компьютере, чтобы человек выбирал их
// галочкой, а не искал файлы.
package apps

import (
	"sort"
	"strings"
)

// App это приложение в списке.
type App struct {
	ID      string `json:"id"` // имя программы на Windows, папка .app на Маке
	Name    string `json:"name"`
	Running bool   `json:"running"`
}

// tidy убирает повторы и ставит запущенные вперёд.
func tidy(in []App) []App {
	by := map[string]int{}
	var out []App
	for _, a := range in {
		a.Name = strings.TrimSpace(a.Name)
		k := strings.ToLower(a.ID)
		if k == "" || a.Name == "" {
			continue
		}
		if i, ok := by[k]; ok {
			out[i].Running = out[i].Running || a.Running
			continue
		}
		by[k] = len(out)
		out = append(out, a)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Running != out[j].Running {
			return out[i].Running
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}
