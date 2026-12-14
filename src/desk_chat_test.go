package main

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Operator messages wait for an offline PC, go out when it connects, and the history survives a restart.
func TestDeskChat(t *testing.T) {
	dir := t.TempDir()
	a := &App{cfg: &Config{}}
	var err error
	if a.audit, err = openAudit(filepath.Join(dir, "audit.log")); err != nil {
		t.Fatal(err)
	}
	defer a.audit.f.Close()
	mk := func() *deskHub {
		return &deskHub{a: a, cfg: &DeskCfg{Registry: filepath.Join(dir, "reg.json")}, agents: map[int]*deskAgent{7: {ID: 7, Name: "Бухгалтер"}},
			live: map[int]*deskLive{}, chats: map[int][]chatMsg{}, chatT: map[string][]time.Time{}}
	}
	a.desk = mk()
	if _, err := a.chatSend(8, "x"); err == nil {
		t.Fatal("unknown PC accepted")
	}
	m, err := a.chatSend(7, "  перезагрузите, пожалуйста \r\n")
	if err != nil || m.Sent || m.Text != "перезагрузите, пожалуйста" {
		t.Fatalf("offline send: %+v %v", m, err)
	}
	lv := &deskLive{out: make(chan any, 4)}
	a.desk.mu.Lock()
	a.desk.live[7] = lv
	a.desk.chatDeliverLocked(7)
	a.desk.mu.Unlock()
	if got := <-lv.out; !strings.Contains(toJSON(got), "перезагрузите") {
		t.Fatalf("delivered %v", got)
	}
	a.desk.chatFromAgent(7, "готово\x07", false)
	a.desk.chatFromAgent(7, "", true)

	get := func(q string) map[string]any {
		rr := httptest.NewRecorder()
		a.uiChat(rr, httptest.NewRequest("GET", "/ui/api/chat?"+q, nil))
		var v map[string]any
		_ = json.Unmarshal(rr.Body.Bytes(), &v)
		return v
	}
	if u := toJSON(get("unread=1")); !strings.Contains(u, `"count":2`) || !strings.Contains(u, "Бухгалтер") {
		t.Fatalf("unread: %s", u)
	}
	// a restart reads the history back from disk
	a.desk = mk()
	h := toJSON(get("id=7&after=0"))
	for _, s := range []string{`"sent":true`, `"text":"готово"`, `"call":true`, "зовёт оператора"} {
		if !strings.Contains(h, s) {
			t.Fatalf("history lacks %s: %s", s, h)
		}
	}
	if !strings.Contains(a.chatText(7, 10), "user (call)") {
		t.Fatal(a.chatText(7, 10))
	}
}

func toJSON(v any) string { b, _ := json.Marshal(v); return string(b) }
