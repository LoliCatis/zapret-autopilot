package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"zapret-autopilot/pilot"

	"zapretvpn/conn"
	"zapretvpn/engine"
	"zapretvpn/vault"
)

// Profile это добавленное подключение: один файл, ссылка или подписка.
type Profile struct {
	ID      string
	Name    string
	URL     string // адрес подписки
	Updated time.Time
	Nodes   []conn.Node
}

// secrets лежат на диске только зашифрованными.
type secrets struct{ Profiles []Profile }

// settings это остальное, ключей тут нет.
type settings struct {
	Mode       engine.Mode
	Profile    string // выбранное подключение
	Node       string // имя сервера; пусто: самый быстрый
	Apps       []Chosen
	Sites      []string
	Pilot      pilot.Memory
	Release    string // версия zapret
	Timestamps string // как метки TCP стояли до нас
}

// Chosen это приложение, выбранное для VPN.
type Chosen struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (c *Core) settingsFile() string { return filepath.Join(c.Dir, "settings.json") }
func (c *Core) secretsFile() string  { return filepath.Join(c.Dir, "connections.bin") }

func (c *Core) load() {
	if b, err := os.ReadFile(c.settingsFile()); err == nil && json.Unmarshal(b, &c.st) != nil {
		c.st = settings{}
		c.Log("Настройки были повреждены, начинаю с чистых")
	}
	if c.st.Mode == "" {
		c.st.Mode = engine.ModeApps
	}
	if err := vault.Load(c.secretsFile(), &c.sec); err != nil {
		os.Rename(c.secretsFile(), c.secretsFile()+".old")
		c.Log("Не открыла подключения: %v. Добавь их заново", err)
	}
}

// saveLocked пишет настройки. Вызывать под замком.
func (c *Core) saveLocked() {
	b, err := json.MarshalIndent(c.st, "", "  ")
	if err == nil {
		err = vault.Write(c.settingsFile(), b)
	}
	if err != nil {
		c.Log("Настройки не записались: %v", err)
	}
}

// Add добавляет подключение из текста: файл, ссылка, ключ или подписка.
func (c *Core) Add(ctx context.Context, name, text string) error {
	name = strings.TrimSpace(name)
	p := Profile{ID: random(8), Name: name, Updated: time.Now()}
	var warn []string
	var err error
	if conn.IsSubscription(text) {
		p.URL = strings.TrimSpace(text)
		if p.Nodes, warn, err = c.fetch(ctx, p.URL); err != nil {
			return err
		}
		if p.Name == "" {
			u, _ := url.Parse(p.URL)
			p.Name = u.Hostname()
		}
	} else {
		if p.Nodes, warn, err = conn.Parse(name, text); err != nil {
			return err
		}
		if p.Name == "" {
			p.Name = p.Nodes[0].Name
			if len(p.Nodes) > 1 {
				p.Name = fmt.Sprintf("%s и ещё %d", p.Name, len(p.Nodes)-1)
			}
		}
	}
	for _, w := range warn {
		c.Log("%s: %s", p.Name, w)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	next := secrets{append(append([]Profile{}, c.sec.Profiles...), p)}
	if err := vault.Save(c.secretsFile(), next); err != nil {
		return err
	}
	c.sec = next
	c.st.Profile, c.st.Node = p.ID, ""
	c.saveLocked()
	c.kick()
	return nil
}

// fetch скачивает подписку. Адрес подписки секретный, в ошибки он не попадает.
func (c *Core) fetch(ctx context.Context, u string) ([]conn.Node, []string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, nil, errors.New("адрес подписки повреждён")
	}
	req.Header.Set("User-Agent", "mihomo/"+engine.Version) // по нему сервер выбирает формат
	res, err := c.HTTP.Do(req)
	if err != nil {
		return nil, nil, errors.New("подписка не скачалась: сервер не ответил")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("подписка не скачалась: сервер ответил %d", res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return nil, nil, errors.New("подписка скачалась не целиком")
	}
	return conn.Parse("", string(b))
}

// Refresh обновляет подписку. При неудаче остаётся прежний список.
func (c *Core) Refresh(ctx context.Context, id string) error {
	c.mu.Lock()
	u := ""
	for _, p := range c.sec.Profiles {
		if p.ID == id {
			u = p.URL
		}
	}
	c.mu.Unlock()
	if u == "" {
		return errors.New("это не подписка, обновлять нечего")
	}
	ns, _, err := c.fetch(ctx, u)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	next := secrets{append([]Profile{}, c.sec.Profiles...)}
	for i := range next.Profiles {
		if next.Profiles[i].ID == id {
			next.Profiles[i].Nodes, next.Profiles[i].Updated = ns, time.Now()
		}
	}
	if err := vault.Save(c.secretsFile(), next); err != nil {
		return err
	}
	c.sec = next
	c.kick()
	return nil
}

// Delete удаляет подключение вместе с ключами.
func (c *Core) Delete(id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	next := secrets{}
	for _, p := range c.sec.Profiles {
		if p.ID != id {
			next.Profiles = append(next.Profiles, p)
		}
	}
	if err := vault.Save(c.secretsFile(), next); err != nil {
		return err
	}
	c.sec = next
	if c.st.Profile == id {
		c.st.Profile, c.st.Node = "", ""
		if len(next.Profiles) > 0 {
			c.st.Profile = next.Profiles[0].ID
		}
		if len(next.Profiles) == 0 && c.want { // остались без VPN: держим запрет
			c.st.Mode = engine.ModeNone
		}
	}
	c.saveLocked()
	c.kick()
	return nil
}

// Choose выбирает подключение и сервер в нём. Пустой сервер: самый быстрый.
func (c *Core) Choose(id, node string) error {
	return c.change(func() error {
		for _, p := range c.sec.Profiles {
			if p.ID == id {
				c.st.Profile, c.st.Node = id, node
				return nil
			}
		}
		return errors.New("такого подключения нет")
	})
}

// SetMode меняет режим на ходу.
func (c *Core) SetMode(m engine.Mode) error {
	return c.change(func() error {
		if m != engine.ModeApps && m != engine.ModeAll && m != engine.ModeNone {
			return errors.New("такого режима нет")
		}
		if m != engine.ModeNone && c.want && len(c.sec.Profiles) == 0 {
			return errors.New("сначала добавь подключение")
		}
		c.st.Mode = m
		return nil
	})
}

// SetApps запоминает приложения для VPN.
func (c *Core) SetApps(as []Chosen) error {
	return c.change(func() error {
		for _, a := range as {
			if _, err := engine.Rules(engine.Plan{Mode: engine.ModeApps, Apps: []engine.App{appOf(a)}}); err != nil {
				return err
			}
		}
		c.st.Apps = as
		return nil
	})
}

// SetSites запоминает сайты для VPN.
func (c *Core) SetSites(in []string) error {
	return c.change(func() error {
		var out []string
		for _, s := range in {
			if strings.TrimSpace(s) == "" {
				continue
			}
			n := engine.Site(s)
			if n == "" {
				return fmt.Errorf("%q не похоже на сайт, нужно имя вроде example.com", s)
			}
			out = append(out, n)
		}
		c.st.Sites = out
		return nil
	})
}

func (c *Core) change(f func() error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := f(); err != nil {
		return err
	}
	c.saveLocked()
	c.kick()
	return nil
}

func appOf(a Chosen) engine.App {
	if strings.HasSuffix(a.ID, ".app") {
		return engine.App{Dir: a.ID}
	}
	return engine.App{Exe: a.ID}
}

// profileLocked отдаёт выбранное подключение.
func (c *Core) profileLocked() (Profile, int) {
	for _, p := range c.sec.Profiles {
		if p.ID != c.st.Profile {
			continue
		}
		if len(p.Nodes) == 1 {
			return p, 0
		}
		for i, n := range p.Nodes {
			if n.Name == c.st.Node {
				return p, i
			}
		}
		return p, -1
	}
	return Profile{}, -1
}
