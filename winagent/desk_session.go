package main

// Windows sessions. A PC has one person at the console; a server has RDP sessions next to it, and the console is
// often at the logon screen. The service chooses where to work: the operator's pick, else the console when
// someone is logged on there, else a connected RDP session.

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const noSession = 0xFFFFFFFF

type winSession struct {
	ID     uint32 `json:"id"`
	User   string `json:"user"` // DOMAIN\name, empty at the logon screen
	Kind   string `json:"kind"` // "console" or "rdp"
	Active bool   `json:"active"`
}

func sessionString(sid uint32, class uintptr) string {
	var buf *uint16
	var n uint32
	r, _, _ := procWTSQuerySessionInfoW.Call(0, uintptr(sid), class, uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
	if r == 0 || buf == nil {
		return ""
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(buf)))
	return windows.UTF16PtrToString(buf)
}

// listSessions: the console and every session someone is logged on to (connected or left disconnected).
func listSessions() []winSession {
	var p *windows.WTS_SESSION_INFO
	var n uint32
	if windows.WTSEnumerateSessions(0, 0, 1, &p, &n) != nil {
		return nil
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(p)))
	console := windows.WTSGetActiveConsoleSessionId()
	var out []winSession
	for _, s := range unsafe.Slice(p, n) {
		if s.SessionID == 0 { // services
			continue
		}
		w := winSession{ID: s.SessionID, Kind: "rdp", Active: s.State == windows.WTSActive || s.State == windows.WTSConnected}
		if s.SessionID == console {
			w.Kind = "console"
		}
		if u := sessionString(s.SessionID, 5); u != "" { // WTSUserName
			w.User = sessionString(s.SessionID, 7) + `\` + u // WTSDomainName
		} else if w.Kind != "console" {
			continue // the RDP listener and sessions still logging on
		}
		out = append(out, w)
	}
	return out
}

func pickSession(list []winSession, console, want uint32) (uint32, error) {
	if want != 0 {
		i := slices.IndexFunc(list, func(s winSession) bool { return s.ID == want })
		switch {
		case i < 0:
			return 0, fmt.Errorf("сеанса %d больше нет", want)
		case !list[i].Active:
			return 0, fmt.Errorf("сеанс %d отключён: экран появится, когда пользователь подключится по RDP", want)
		}
		return want, nil
	}
	for _, s := range list {
		if s.ID == console && s.User != "" {
			return s.ID, nil
		}
	}
	for _, s := range list {
		if s.Active && s.User != "" {
			return s.ID, nil
		}
	}
	if console != noSession {
		return console, nil // the logon screen
	}
	return 0, errors.New("никто не работает за компьютером (нет активного сеанса)")
}

func sessionsText(list []winSession, used, want uint32) string {
	var b strings.Builder
	for _, s := range list {
		mark, state, user := " ", "connected", s.User
		if s.ID == used {
			mark = "*"
		}
		if !s.Active {
			state = "disconnected"
		}
		if user == "" {
			user = "(logon screen)"
		}
		fmt.Fprintf(&b, "%s %d\t%s\t%s\t%s\n", mark, s.ID, s.Kind, state, user)
	}
	if want == 0 {
		b.WriteString("choice: automatic\n")
	} else {
		fmt.Fprintf(&b, "choice: session %d\n", want)
	}
	return b.String()
}

// sessionsInfo is one view-protocol message (mInfo) with the sessions, for the viewer's list.
func sessionsInfo(list []winSession, used uint32) []byte {
	js, _ := json.Marshal(map[string]any{"sessions": list, "session": used})
	b := binary.LittleEndian.AppendUint32(nil, uint32(1+len(js)))
	return append(append(b, 0x06), js...)
}
