package split

import "zapret-autopilot/flowseal"

// Methods это способы для перебора. Имена видит человек.
func Methods() (out []flowseal.Strategy) {
	for _, m := range [][2]string{
		{"Запись пополам", "rec=midsld"},
		{"Запись у имени", "rec=sni+1"},
		{"Пакет пополам", "cut=midsld"},
		{"Пакет у имени", "cut=sni+1"},
		{"Первый байт", "cut=1"},
		{"Первый байт и имя", "cut=1,midsld"},
		{"Запись и пакет", "rec=midsld cut=midsld"},
		{"Запись, первый байт", "rec=midsld cut=1"},
		{"Запись у имени, пакет пополам", "rec=sni+1 cut=midsld"},
		{"Три записи", "rec=sni,midsld,endsni"},
		{"Обратный порядок, имя", "cut=midsld disorder"},
		{"Обратный порядок, первый байт", "cut=1 disorder"},
		{"Обратный порядок, запись", "rec=midsld cut=midsld disorder"},
		{"Обратный порядок, три куска", "cut=1,midsld,endsni disorder"},
		{"Срочный байт, имя", "cut=midsld oob"},
		{"Срочный байт, первый байт", "cut=1 oob"},
		{"Срочный байт, запись", "rec=midsld cut=sni+1 oob"},
		{"С паузой, имя", "cut=midsld delay=60"},
		{"С паузой, запись", "rec=midsld cut=1,midsld delay=60"},
	} {
		out = append(out, flowseal.Strategy{Name: m[0], Args: m[1]})
	}
	return
}
