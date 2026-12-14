package main

// The chat screen of the console window: messages with the operator, a line to type in, "call the operator".
// With the service, what the user types goes to it through public\cmd.txt (one request at a time).

import (
	"strings"
	"time"
	"unicode"
)

func (u *consoleUI) openChat() {
	u.screen = "chat"
	u.d.chatNew.Store(false)
}

// chatLines: the chat part of the log, oldest first.
func chatLines(logs []logLine) []logLine {
	var out []logLine
	for _, l := range logs {
		if l.Kind == "chat-op" || l.Kind == "chat-me" {
			out = append(out, l)
		}
	}
	return out
}

func (u *consoleUI) drawChat(f *frame, h int) {
	_, logs := u.d.snapshot()
	u.titleBar(f, "чат с оператором")
	f.add("")
	var body []string
	for _, l := range chatLines(logs) {
		who, col := cCyan+bold+"Вы", cCyan
		if l.Kind == "chat-op" {
			who, col = cViolet+bold+"Оператор", cViolet
		}
		body = append(body, "  "+cDim+l.T.Format("15:04")+reset+" "+who+reset)
		for _, p := range strings.Split(l.Text, "\n") {
			for _, w := range wrap(p, f.w-8) {
				body = append(body, "        "+col+w+reset)
			}
		}
	}
	if len(body) == 0 {
		body = append(body, "  "+cGray+"Напишите оператору — он увидит сообщение у себя. Кнопка F1 позовёт его."+reset)
	}
	room := max(1, h-len(f.lines)-7)
	if len(body) > room {
		body = body[len(body)-room:]
	}
	for _, l := range body {
		f.add(l)
	}
	for len(f.lines) < h-6 {
		f.add("")
	}
	f.rule("Ваше сообщение")
	in := string(u.chatIn)
	if r := []rune(in); len(r) > f.w-8 {
		in = "…" + string(r[len(r)-(f.w-9):])
	}
	f.add("  " + cWhite + "> " + in + reset + cCyan + "▌" + reset)
	if u.flash != "" && time.Now().Before(u.flashUntil) {
		f.add("  " + cYellow + u.flash + reset)
	} else {
		f.add("")
	}
	f.buttonsRow([]button{
		{label: "Отправить", key: 0x0D, act: u.chatSend, style: "primary"},
		{label: "Позвать оператора", key: 0x70, act: u.chatCall},
		{label: "Назад", key: 0x1B, act: func() { u.screen = "main" }},
	}, u.hover, 0)
}

// chatKey edits the line being typed; true when the key was used.
func (u *consoleUI) chatKey(e uiEvent) bool {
	switch {
	case e.key == 0x08: // backspace
		if n := len(u.chatIn); n > 0 {
			u.chatIn = u.chatIn[:n-1]
		}
		return true
	case e.key == 0x0D || e.key == 0x1B || e.key == 0x70:
		return false // buttons
	case e.ch >= 32 && unicode.IsPrint(e.ch) && !e.ctrl:
		if len(u.chatIn) < 1000 {
			u.chatIn = append(u.chatIn, e.ch)
		}
		return true
	case e.ctrl && (e.key == 'V'): // paste
		if s, err := clipboardGet(); err == nil {
			for _, r := range strings.ReplaceAll(s, "\r", "") {
				if (r >= 32 || r == '\n') && len(u.chatIn) < 1000 {
					u.chatIn = append(u.chatIn, r)
				}
			}
		}
		return true
	}
	return false
}

func (u *consoleUI) chatSend() {
	t := strings.TrimSpace(string(u.chatIn))
	if t == "" {
		return
	}
	if u.svc {
		u.toService("chat " + strings.ReplaceAll(t, "\n", " "))
		u.chatIn = nil
		return
	}
	if err := u.d.sendChat(t, false); err != nil {
		u.setFlash(err.Error())
		return
	}
	u.chatIn = nil
}

func (u *consoleUI) chatCall() {
	if u.svc {
		u.toService("call")
		u.setFlash("оператор получит уведомление")
		return
	}
	if err := u.d.sendChat("", true); err != nil {
		u.setFlash(err.Error())
		return
	}
	u.setFlash("оператор получит уведомление")
}

// chatNotice opens the chat when the operator wrote (window mode: chatNew; service mode: new lines in the log).
func (u *consoleUI) chatNotice() {
	if u.svc {
		_, logs := u.d.snapshot()
		n := 0
		for _, l := range logs {
			if l.Kind == "chat-op" {
				n++
			}
		}
		if n > u.chatSeen && u.chatSeen >= 0 && u.screen == "main" {
			u.screen = "chat"
			flashConsole()
		}
		u.chatSeen = n
		return
	}
	if u.d.chatNew.Swap(false) && u.screen == "main" {
		u.screen = "chat"
	}
}

// svcWriter passes requests to the service one by one: it reads cmd.txt once a second.
func (u *consoleUI) svcWriter() {
	for cmd := range u.svcQ {
		if err := sendServiceCmd(cmd); err != nil {
			u.setFlash("служба не принимает команды: " + err.Error())
		}
		time.Sleep(1500 * time.Millisecond)
	}
}
