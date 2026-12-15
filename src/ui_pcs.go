package main

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// deskHW is the hardware summary an agent sends on connect (mcpwin 0.2.2+).
type deskHW struct {
	CPU   string     `json:"cpu,omitempty"`
	Cores int        `json:"cores,omitempty"`
	RAMMB int        `json:"ram_mb,omitempty"`
	Model string     `json:"model,omitempty"`
	Board string     `json:"board,omitempty"`
	GPU   []string   `json:"gpu,omitempty"`
	Disks []deskDisk `json:"disks,omitempty"`
	IPs   []string   `json:"ips,omitempty"`
	MACs  []string   `json:"macs,omitempty"`
	Boot  time.Time  `json:"boot,omitempty"`
}

type deskDisk struct {
	Name  string `json:"name"`
	Total uint64 `json:"total"`
	Free  uint64 `json:"free"`
}

// clean bounds what an agent may store in the registry.
func (hw *deskHW) clean() *deskHW {
	list := func(in []string, n, w int) []string {
		var out []string
		for _, s := range in {
			if len(out) == n {
				break
			}
			if s = clipS(s, w); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	c := &deskHW{CPU: clipS(hw.CPU, 96), Cores: min(max(hw.Cores, 0), 1024), RAMMB: min(max(hw.RAMMB, 0), 1<<24),
		Model: clipS(hw.Model, 96), Board: clipS(hw.Board, 96), GPU: list(hw.GPU, 4, 96),
		IPs: list(hw.IPs, 8, 45), MACs: list(hw.MACs, 8, 17), Boot: hw.Boot}
	for _, d := range hw.Disks {
		if len(c.Disks) == 26 {
			break
		}
		c.Disks = append(c.Disks, deskDisk{Name: clipS(d.Name, 4), Total: d.Total, Free: min(d.Free, d.Total)})
	}
	return c
}

type uiPC struct {
	deskAgent
	Online   bool      `json:"online"`
	Since    time.Time `json:"since,omitempty"` // online since
	Sessions int       `json:"sessions"`
	Paused   bool      `json:"paused"`
	Viewing  int       `json:"viewing"`
	ViewOK   bool      `json:"view_ok"` // the agent can be controlled live
	Unread   int       `json:"unread"`  // chat messages from the user the operator has not read
}

// uiPCs: GET lists the remote-help PCs; POST {op: note|forget, id, note} changes one.
func (a *App) uiPCs(w http.ResponseWriter, r *http.Request) {
	h := a.desk
	if h == nil {
		writeJSON(w, 200, map[string]any{"enabled": false, "pcs": []uiPC{}})
		return
	}
	if r.Method == http.MethodPost {
		var x struct {
			Op      string `json:"op"`
			ID      int    `json:"id"`
			Note    string `json:"note"`
			Name    string `json:"name"`
			Project string `json:"project"`
			On      bool   `json:"on"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&x); err != nil {
			jerr(w, 400, "bad request")
			return
		}
		var msg string
		var err error
		switch x.Op {
		case "name":
			msg, err = a.deskName(x.ID, x.Name)
		case "project":
			msg, err = a.deskProject(x.ID, x.Project)
		case "note":
			msg, err = a.deskNote(x.ID, x.Note)
		case "fav":
			msg, err = a.deskFlag(x.ID, "fav", x.On)
		case "ask_view":
			msg, err = a.deskFlag(x.ID, "ask_view", x.On)
		case "no_update":
			msg, err = a.deskFlag(x.ID, "no_update", x.On)
		case "forget":
			msg, err = a.deskForget(x.ID)
		default:
			jerr(w, 400, "unknown op")
			return
		}
		a.uiLog(r, "pc_"+x.Op, map[string]any{"id": x.ID, "ok": err == nil})
		if err != nil {
			jerr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]string{"message": msg})
		return
	}
	h.mu.Lock()
	out := make([]uiPC, 0, len(h.agents))
	for id, ag := range h.agents {
		p := uiPC{deskAgent: *ag}
		p.Key = fingerprint(ag.Key)
		if lv := h.live[id]; lv != nil {
			lv.mu.Lock()
			p.Online, p.Since, p.Sessions, p.Paused, p.Elevated, p.Viewing = true, lv.since, lv.sessions, lv.paused, lv.elevated, lv.viewing
			p.ViewOK = h.cfg.ViewBinary != "" && !verLess(ag.Ver, viewMinVer)
			if lv.user != "" {
				p.User = lv.user
			}
			lv.mu.Unlock()
		}
		if _, loaded := h.chats[id]; loaded {
			for _, m := range h.chats[id] {
				if m.From == "user" && m.Seq > ag.ChatRead {
					p.Unread++
				}
			}
		}
		out = append(out, p)
	}
	h.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Fav != out[j].Fav {
			return out[i].Fav
		}
		if out[i].Online != out[j].Online {
			return out[i].Online
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	projects := map[string]bool{}
	if es, err := a.fsys.list("kb", "projects", 1, false); err == nil {
		for _, e := range es {
			if e.Type == "dir" {
				projects[strings.TrimPrefix(e.Path, "projects/")] = true
			}
		}
	}
	for _, p := range out {
		if p.Project != "" {
			projects[p.Project] = true
		}
	}
	pl := make([]string, 0, len(projects))
	for p := range projects {
		pl = append(pl, p)
	}
	sort.Strings(pl)
	writeJSON(w, 200, map[string]any{"enabled": true, "pcs": out, "projects": pl, "latest": h.exeVer(), "download": "/dl/mcp016desk.exe", "view": h.cfg.ViewBinary != "", "opapp": h.cfg.OpBinary != ""})
}

// uiPassword changes the passphrase: needs the current one; other web sessions are signed out.
func (a *App) uiPassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jerr(w, 405, "POST only")
		return
	}
	var x struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&x); err != nil {
		jerr(w, 400, "bad request")
		return
	}
	if locked, d := a.lim.locked(); locked {
		jerr(w, 429, "Слишком много неудачных попыток, повторите через "+(d.Round(time.Minute)).String())
		return
	}
	if !a.auth.checkPass(x.Current) {
		a.audit.log(map[string]any{"ev": "password_change_fail", "ip": clientIP(r).String(), "lockout": a.lim.fail()})
		time.Sleep(time.Second)
		jerr(w, 403, "Текущий пароль неверный") // not 401: the page would take it for an expired session
		return
	}
	n := utf8.RuneCountInString(x.New)
	switch {
	case n < minPassLen:
		jerr(w, 400, "Новый пароль короче 10 символов")
		return
	case n > 256:
		jerr(w, 400, "Новый пароль длиннее 256 символов")
		return
	case strings.TrimSpace(x.New) != x.New:
		jerr(w, 400, "Пароль не должен начинаться или заканчиваться пробелом")
		return
	case x.New == x.Current:
		jerr(w, 400, "Новый пароль совпадает с текущим")
		return
	}
	bak, err := a.auth.setPass(a.cfg.AuthFile, x.New, filepath.Dir(a.cfg.StateFile))
	if err != nil {
		a.audit.log(map[string]any{"ev": "password_change_error", "ip": clientIP(r).String(), "error": err.Error()})
		jerr(w, 500, "Не удалось сохранить пароль: "+err.Error())
		return
	}
	a.lim.ok()
	keep := ""
	if c, err := r.Cookie(uiCookie); err == nil {
		keep = c.Value
	}
	a.sess.dropOthers(keep)
	a.st.revokeAll() // a leaked passphrase may already have produced tokens
	a.audit.log(map[string]any{"ev": "password_changed", "ip": clientIP(r).String(), "backup": bak})
	writeJSON(w, 200, map[string]string{"message": "Пароль изменён. Другие сеансы веб-интерфейса завершены, MCP-клиенты (например, Claude) нужно подключить заново."})
}

func (s *uiSessions) dropOthers(tok string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := sha(tok)
	for h := range s.m {
		if h != k {
			s.endLocked(h)
		}
	}
}
