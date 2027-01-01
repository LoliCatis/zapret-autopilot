package apps

// List на Linux отдаёт пример: программа там запускается только при разработке.
func List() ([]App, error) {
	return tidy([]App{{"chrome.exe", "Google Chrome", true}, {"Discord.exe", "Discord", true}, {"Telegram.exe", "Telegram", true},
		{"steam.exe", "Steam", false}, {"firefox.exe", "Firefox", false}, {"Spotify.exe", "Spotify", false}, {"ChatGPT.exe", "ChatGPT", false},
		{"Claude.exe", "Claude", false}, {"curl", "curl", false}}), nil
}
