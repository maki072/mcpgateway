package main

// Chat between the operator and the person at a remote-help PC. Messages travel over the agent's control link
// (no stream needed), are kept per PC next to the registry and are the same for the web UI, the operator app
// and the rd tool. Messages for an offline PC wait and are delivered when it connects.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const chatKeep = 300 // messages kept per PC

type chatMsg struct {
	Seq  int64     `json:"seq"`
	At   time.Time `json:"at"`
	From string    `json:"from"` // op | user | sys
	Text string    `json:"text"`
	Call bool      `json:"call,omitempty"` // the user pressed "call the operator"
	Sent bool      `json:"sent,omitempty"` // op message handed to the agent
}

func (h *deskHub) chatDir() string { return filepath.Join(filepath.Dir(h.cfg.Registry), "desk_chat") }

// chatLocked returns the history of a PC, loading it on first use. Caller holds h.mu.
func (h *deskHub) chatLocked(id int) []chatMsg {
	if l, ok := h.chats[id]; ok {
		return l
	}
	var l []chatMsg
	if b, err := os.ReadFile(filepath.Join(h.chatDir(), fmt.Sprintf("%05d.json", id))); err == nil {
		_ = json.Unmarshal(b, &l)
	}
	h.chats[id] = l
	return l
}

func (h *deskHub) chatSaveLocked(id int) {
	l := h.chats[id]
	if len(l) > chatKeep {
		l = append([]chatMsg(nil), l[len(l)-chatKeep:]...)
		h.chats[id] = l
	}
	_ = os.MkdirAll(h.chatDir(), 0o700)
	b, _ := json.Marshal(l)
	p := filepath.Join(h.chatDir(), fmt.Sprintf("%05d.json", id))
	if os.WriteFile(p+".tmp", b, 0o600) == nil {
		_ = os.Rename(p+".tmp", p)
	}
}

// chatAddLocked appends a message and returns it. Caller holds h.mu.
func (h *deskHub) chatAddLocked(id int, m chatMsg) chatMsg {
	l := h.chatLocked(id)
	m.Seq = 1
	if len(l) > 0 {
		m.Seq = l[len(l)-1].Seq + 1
	}
	m.At = time.Now().UTC()
	h.chats[id] = append(l, m)
	h.chatSaveLocked(id)
	return m
}

// chatDeliverLocked hands the operator's undelivered messages to an online agent. Caller holds h.mu.
func (h *deskHub) chatDeliverLocked(id int) {
	lv := h.live[id]
	if lv == nil {
		return
	}
	l := h.chats[id]
	changed := false
	for i := range l {
		if l[i].From != "op" || l[i].Sent {
			continue
		}
		select {
		case lv.out <- map[string]any{"t": "chat", "text": l[i].Text, "seq": l[i].Seq}:
			l[i].Sent, changed = true, true
		default:
			return
		}
	}
	if changed {
		h.chatSaveLocked(id)
	}
}

// chatSend stores an operator message and delivers it now or when the PC connects.
func (a *App) chatSend(id int, text string) (chatMsg, error) {
	h := a.desk
	text = strings.TrimSpace(clip(strings.ReplaceAll(text, "\r", ""), 2000))
	if text == "" {
		return chatMsg{}, errors.New("text is required")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.agents[id] == nil {
		return chatMsg{}, fmt.Errorf("pc-%05d is not registered", id)
	}
	m := h.chatAddLocked(id, chatMsg{From: "op", Text: text})
	h.chatDeliverLocked(id)
	if l := h.chats[id]; len(l) > 0 {
		m = l[len(l)-1]
	}
	return m, nil
}

// chatFromAgent stores what the user typed (or a call for the operator).
func (h *deskHub) chatFromAgent(id int, text string, call bool) {
	text = strings.TrimSpace(clip(strings.Map(func(r rune) rune {
		if r < 32 && r != '\n' {
			return -1
		}
		return r
	}, text), 2000))
	if text == "" && !call {
		return
	}
	if call && text == "" {
		text = "зовёт оператора"
	}
	h.mu.Lock()
	h.chatAddLocked(id, chatMsg{From: "user", Text: text, Call: call})
	h.mu.Unlock()
	h.a.audit.log(map[string]any{"ev": "desk_chat_in", "id": id, "call": call, "len": len(text)})
}

// chatText renders the last n messages for the rd tool.
func (a *App) chatText(id, n int) string {
	h := a.desk
	h.mu.Lock()
	l := h.chatLocked(id)
	if len(l) > n {
		l = l[len(l)-n:]
	}
	l = append([]chatMsg(nil), l...)
	h.mu.Unlock()
	if len(l) == 0 {
		return fmt.Sprintf("pc-%05d: no chat messages yet", id)
	}
	var sb strings.Builder
	for _, m := range l {
		who := map[string]string{"op": "operator", "user": "user", "sys": "system"}[m.From]
		if m.Call {
			who += " (call)"
		}
		if m.From == "op" && !m.Sent {
			who += " (not delivered yet)"
		}
		fmt.Fprintf(&sb, "%s %s: %s\n", m.At.Local().Format("2006-01-02 15:04"), who, strings.ReplaceAll(m.Text, "\n", "\n    | "))
	}
	return sb.String()
}

// uiChat: GET ?id=&after= history; GET ?unread=1 what waits for the operator; POST {op:send|read, id, text, seq}.
func (a *App) uiChat(w http.ResponseWriter, r *http.Request) {
	h := a.desk
	if h == nil {
		jerr(w, 404, "remote help is not configured")
		return
	}
	if r.Method == http.MethodPost {
		var x struct {
			Op   string `json:"op"`
			ID   int    `json:"id"`
			Text string `json:"text"`
			Seq  int64  `json:"seq"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&x); err != nil {
			jerr(w, 400, "bad request")
			return
		}
		switch x.Op {
		case "send":
			m, err := a.chatSend(x.ID, x.Text)
			if err != nil {
				jerr(w, 400, err.Error())
				return
			}
			a.uiLog(r, "pc_chat", map[string]any{"id": x.ID, "len": len(m.Text)})
			writeJSON(w, 200, m)
		case "read":
			h.mu.Lock()
			if ag := h.agents[x.ID]; ag != nil && x.Seq > ag.ChatRead {
				ag.ChatRead, h.dirty = x.Seq, true
			}
			h.mu.Unlock()
			writeJSON(w, 200, map[string]bool{"ok": true})
		default:
			jerr(w, 400, "unknown op")
		}
		return
	}
	q := r.URL.Query()
	if q.Get("unread") != "" {
		type item struct {
			ID    int     `json:"id"`
			Name  string  `json:"name"`
			Count int     `json:"count"`
			Last  chatMsg `json:"last"`
		}
		var out []item
		h.mu.Lock()
		for id, ag := range h.agents {
			n, last := 0, chatMsg{}
			for _, m := range h.chatLocked(id) {
				if m.From == "user" && m.Seq > ag.ChatRead {
					n, last = n+1, m
				}
			}
			if n > 0 {
				name := ag.Name
				if name == "" {
					name = ag.Host
				}
				out = append(out, item{ID: id, Name: name, Count: n, Last: last})
			}
		}
		h.mu.Unlock()
		sort.Slice(out, func(i, j int) bool { return out[i].Last.Seq > out[j].Last.Seq || out[i].ID < out[j].ID })
		writeJSON(w, 200, map[string]any{"unread": out})
		return
	}
	id, _ := strconv.Atoi(q.Get("id"))
	after, _ := strconv.ParseInt(q.Get("after"), 10, 64)
	h.mu.Lock()
	ag := h.agents[id]
	if ag == nil {
		h.mu.Unlock()
		jerr(w, 404, "unknown pc")
		return
	}
	msgs := []chatMsg{}
	for _, m := range h.chatLocked(id) {
		if m.Seq > after {
			msgs = append(msgs, m)
		}
	}
	read := ag.ChatRead
	h.mu.Unlock()
	writeJSON(w, 200, map[string]any{"msgs": msgs, "read": read})
}

// deskFlag sets an operator flag of a PC: fav (favourite) or ask_view (ask the user before screen control).
func (a *App) deskFlag(id int, flag string, on bool) (string, error) {
	h := a.desk
	h.mu.Lock()
	defer h.mu.Unlock()
	ag := h.agents[id]
	if ag == nil {
		return "", fmt.Errorf("pc-%05d is not registered", id)
	}
	switch flag {
	case "fav":
		ag.Fav = on
		if on {
			return fmt.Sprintf("pc-%05d в избранном", id), h.saveLocked()
		}
		return fmt.Sprintf("pc-%05d убран из избранного", id), h.saveLocked()
	case "ask_view":
		ag.AskView = on
		if on {
			return fmt.Sprintf("pc-%05d: перед управлением экраном пользователя спросят", id), h.saveLocked()
		}
		return fmt.Sprintf("pc-%05d: со службой экран открывается без вопроса", id), h.saveLocked()
	case "no_update":
		ag.NoUpdate = on
		if on {
			return fmt.Sprintf("pc-%05d: автоматическое обновление выключено", id), h.saveLocked()
		}
		return fmt.Sprintf("pc-%05d: агент обновляется автоматически", id), h.saveLocked()
	}
	return "", errors.New("unknown flag")
}

// loadChats reads every stored history at start, so unread counts are right before anyone opens a chat.
func (h *deskHub) loadChats() {
	es, _ := os.ReadDir(h.chatDir())
	for _, e := range es {
		n := strings.TrimSuffix(e.Name(), ".json")
		if id, err := strconv.Atoi(n); err == nil && n != e.Name() {
			h.chatLocked(id)
		}
	}
}
