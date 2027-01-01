package core

import (
	"runtime"
	"slices"
	"strings"

	"zapretvpn/engine"
)

// View это всё, что видит окно. Ключей и адресов серверов тут нет.
type View struct {
	OS       string        `json:"os"`
	Want     bool          `json:"want"`
	Phase    string        `json:"phase"`
	Error    string        `json:"error"`
	Mode     engine.Mode   `json:"mode"`
	VPN      VPNState      `json:"vpn"`
	Zapret   ZapretState   `json:"zapret"`
	Profiles []ProfileView `json:"profiles"`
	Profile  string        `json:"profile"`
	Node     string        `json:"node"`
	Apps     []Chosen      `json:"apps"`
	Sites    []string      `json:"sites"`
	Up       int64         `json:"up"`
	Down     int64         `json:"down"`
	Roads    []Road        `json:"roads"`
	Best     []Best        `json:"best"`
	Logs     []string      `json:"logs"`
}

// ProfileView это подключение без ключей.
type ProfileView struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	Kind  string   `json:"kind"`
	Sub   bool     `json:"sub"`
	Nodes []string `json:"nodes"`
}

// Road это дорога одной программы прямо сейчас.
type Road struct {
	Name   string `json:"name"`
	VPN    int    `json:"vpn"`
	Zapret int    `json:"zapret"`
	Direct int    `json:"direct"`
}

// Best это строка рейтинга методов.
type Best struct {
	Name   string   `json:"name"`
	Passed int      `json:"passed"`
	Failed []string `json:"failed"`
}

// View отдаёт снимок состояния.
func (c *Core) View() View {
	c.mu.Lock()
	v := View{OS: runtime.GOOS, Want: c.want, Phase: c.v.Phase, Error: c.v.Error, Mode: c.st.Mode, VPN: c.v.VPN, Zapret: c.v.Zapret,
		Profile: c.st.Profile, Node: c.st.Node, Apps: slices.Clone(c.st.Apps), Sites: slices.Clone(c.st.Sites),
		Up: c.v.Traffic.Up, Down: c.v.Traffic.Down, Profiles: []ProfileView{}, Roads: []Road{}, Best: []Best{}}
	for _, p := range c.sec.Profiles {
		pv := ProfileView{ID: p.ID, Name: p.Name, Sub: p.URL != ""}
		for i, n := range p.Nodes {
			if i == 0 {
				pv.Kind = n.Kind
			} else if pv.Kind != n.Kind {
				pv.Kind = "разные"
			}
			pv.Nodes = append(pv.Nodes, n.Name)
		}
		v.Profiles = append(v.Profiles, pv)
	}
	for n, p := range c.v.Traffic.Apps {
		v.Roads = append(v.Roads, Road{n, p.VPN, p.Zapret, p.Direct})
	}
	for _, s := range c.st.Pilot.Ranked {
		v.Best = append(v.Best, Best{s.Name, s.Passed, slices.Clone(s.Failed)})
	}
	c.mu.Unlock()
	if v.Apps == nil {
		v.Apps = []Chosen{}
	}
	if v.Sites == nil {
		v.Sites = []string{}
	}
	slices.SortFunc(v.Roads, func(a, b Road) int {
		if d := b.VPN - a.VPN; d != 0 {
			return d
		}
		return strings.Compare(a.Name, b.Name)
	})
	c.logMu.Lock()
	v.Logs = append([]string{}, c.logs...)
	c.logMu.Unlock()
	return v
}
