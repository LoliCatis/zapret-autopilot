# ZapretVPN 0.1

VPN и запрет в одном окне. VPN работает для выбранных приложений и сайтов, остальному помогает запрет, который сам проверяет методы и берёт лучший.

## Первый запуск

1. **Windows:** запусти `ZapretVPN.exe` и разреши права администратора. **Мак:** распакуй архив, перенеси `ZapretVPN.app` в «Программы» и открой. Программа не подписана Apple, поэтому в первый раз: «Системные настройки», «Конфиденциальность и безопасность», «Всё равно открыть». При включении Мак спросит пароль.
2. Закрой AmneziaVPN, Happ и ZapretAutopilot: два VPN или два запрета сразу мешают друг другу.
3. Вкладка «Подключения»: выбери файл `.conf` из личного кабинета Amnezia («Файлы конфигурации»), либо вставь ссылку или адрес подписки.
4. Вкладка «Приложения и сайты»: отметь, кому нужен VPN.
5. Нажми большую кнопку.

Ключ `vpn://` от Premium не подходит: он работает только в самой Amnezia, нужен файл `.conf`.

## Что важно знать

- Если сервер VPN пропал, выбранные приложения остаются без интернета, мимо VPN они не уходят.
- Свёрнутое окно продолжает работать, закрытое выключает всё.
- На Маке запрет открывает YouTube и Discord, но голос в Discord через него не работает: для голоса отметь Discord на вкладке приложений.
- На Маке Safari и программы на его движке используют общий процесс, поэтому через VPN пойдут вместе.
- Ключи лежат на диске зашифрованными (на Windows DPAPI, на Маке Связка ключей).

## Сборка и проверки

```
go test ./...
GOOS=windows GOARCH=amd64 go build -trimpath -tags desktop,production -ldflags "-s -w -H windowsgui" -o out/ZapretVPN.exe .
sh build/mac.sh                       # на Маке
python3 tools/e2e.py ...              # Linux, root: сервер AmneziaWG 3.1 и фильтр провайдера
python3 tools/live.py ...             # настоящие Windows и Мак, так это делает GitHub Actions
```

Манифест и значок Windows: `go run github.com/tc-hib/go-winres@latest make --in winres/winres.json --arch amd64`.

## Чужие программы

- [mihomo](https://github.com/MetaCubeX/mihomo) 1.19.36, GPL-3.0. Скачивается с GitHub при первом включении, сумма сверяется, запускается отдельным процессом.
- [zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube) и WinDivert, только Windows. Скачиваются так же, как в ZapretAutopilot.
- [Wails](https://github.com/wailsapp/wails), MIT. Окно программы.
