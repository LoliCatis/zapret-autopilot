//go:build windows || darwin

// ZapretVPN: VPN и запрет в одном окне.
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/menu"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"zapretvpn/core"
	"zapretvpn/ui"
)

func main() {
	if err := run(); err != nil {
		fatal(err.Error())
		os.Exit(1)
	}
}

func run() error {
	dir, err := core.Root()
	if err != nil {
		return err
	}
	c, err := core.New(dir)
	if err != nil {
		return fmt.Errorf("не открылась папка программы %s: %w", dir, err)
	}
	var ctx context.Context
	m := menu.NewMenu() // без меню «Правка» на Маке не работает вставка с клавиатуры
	if edit := menu.EditMenu(); mac {
		m.Append(menu.AppMenu())
		m.Append(edit)
	}
	return wails.Run(&options.App{
		Title: "ZapretVPN", Width: 1000, Height: 680, MinWidth: 780, MinHeight: 560,
		Menu:        m,
		AssetServer: &assetserver.Options{Assets: ui.Page(), Handler: http.Handler(ui.Handler(c))},
		SingleInstanceLock: &options.SingleInstanceLock{UniqueId: "zapretvpn-7c1e", OnSecondInstanceLaunch: func(options.SecondInstanceData) {
			runtime.WindowUnminimise(ctx)
			runtime.Show(ctx)
		}},
		Windows: &windows.Options{WebviewUserDataPath: webData(dir)},
		OnStartup: func(x context.Context) {
			ctx = x
			if !alone() {
				runtime.MessageDialog(ctx, runtime.MessageDialogOptions{Type: runtime.ErrorDialog, Title: "ZapretVPN",
					Message: "Уже открыт ZapretAutopilot. Закрой его и запусти ZapretVPN снова."})
				os.Exit(1)
			}
		},
		OnBeforeClose: func(context.Context) (stay bool) {
			if !c.View().Want {
				return false
			}
			a, err := runtime.MessageDialog(ctx, runtime.MessageDialogOptions{Type: runtime.QuestionDialog, Title: "Закрыть ZapretVPN?",
				Message: "VPN и запрет выключатся. Чтобы они работали дальше, окно можно свернуть.",
				Buttons: []string{"Закрыть", "Отмена"}, DefaultButton: "Закрыть", CancelButton: "Отмена"})
			return err == nil && a != "Закрыть" && a != "Yes" // на Windows кнопки всегда Yes и No
		},
		OnShutdown: func(context.Context) { c.Close() },
	})
}
