package main

import "testing"

func TestPickSession(t *testing.T) {
	server := []winSession{ // console at the logon screen, one RDP user connected, one left
		{ID: 1, Kind: "console", Active: true},
		{ID: 2, User: `D\left`, Kind: "rdp"},
		{ID: 3, User: `D\admin`, Kind: "rdp", Active: true},
	}
	pc := []winSession{{ID: 1, User: `PC\u`, Kind: "console", Active: true}, {ID: 2, User: `PC\r`, Kind: "rdp", Active: true}}
	for _, c := range []struct {
		name          string
		list          []winSession
		console, want uint32
		got           uint32
		fail          bool
	}{
		{"server: the connected RDP session", server, 1, 0, 3, false},
		{"a person at the console comes first", pc, 1, 0, 1, false},
		{"the operator's pick", pc, 1, 2, 2, false},
		{"nobody logged on: the logon screen", server[:2], 1, 0, 1, false},
		{"picked session is disconnected", server, 1, 2, 0, true},
		{"picked session is gone", server, 1, 9, 0, true},
		{"no console at all", nil, noSession, 0, 0, true},
	} {
		got, err := pickSession(c.list, c.console, c.want)
		if got != c.got || (err != nil) != c.fail {
			t.Errorf("%s: got %d, %v", c.name, got, err)
		}
	}
	if len(listSessions()) == 0 {
		t.Error("no sessions on this machine")
	}
}
