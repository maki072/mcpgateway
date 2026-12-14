package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func execArg(t *testing.T, a *App, x loginArgs) (string, error) {
	t.Helper()
	if x.Mode == "write" {
		x.Reason, x.BackupNote = "test of the shell mode", "nothing to back up"
	}
	return a.dlExec(context.Background(), x)
}

func setParams(t *testing.T, a *App, raw string) string {
	t.Helper()
	var x loginArgs
	if err := decode(json.RawMessage(raw), &x); err != nil {
		t.Fatal(err)
	}
	s, err := a.dlSet(x)
	if err != nil {
		t.Fatalf("set %s: %v", raw, err)
	}
	return s
}

// The case of the task: a switch whose exec channel works, but loses the configuration mode.
func TestSetShellKeepsConfigMode(t *testing.T) {
	a, id := fakeLogin(t, "rgos", false)
	if got := fakeExec(t, a, id, "show vlan", "read", 0); got != "exit 0\nshow vlan" {
		t.Fatalf("exec: %q", got)
	}
	if got := setParams(t, a, `{"op":"set","id":"`+id+`","mode":"shell"}`); !strings.Contains(got, "mode=shell (now shell)") {
		t.Fatalf("set: %q", got)
	}
	for _, c := range [][2]string{{"configure terminal", "QSW-6910(config)#"}, {"vlan 150", "QSW-6910(config-vlan)#"}, {"name ESPD", "QSW-6910(config-vlan)#"}} {
		want := "exit 0 (shell), prompt " + c[1] + "\nran " + c[0]
		if got := fakeExec(t, a, id, c[0], "write", 0); got != want {
			t.Errorf("%s: %q", c[0], got)
		}
	}
	// a read call changes nothing while the device is in configuration mode
	if _, err := execArg(t, a, loginArgs{ID: id, Command: "name x"}); err == nil {
		t.Error("read call typed into configuration mode")
	}
	if got := fakeExec(t, a, id, "end", "write", 0); got != "exit 0 (shell), prompt QSW-6910#\nran end" {
		t.Errorf("end: %q", got)
	}
	for _, c := range []loginArgs{{Command: "configure terminal"}, {Command: "no vlan 150"}, {Command: "reload", Mode: "write"},
		{Command: "show clock", Stdin: "show vlan\nreload", Mode: "write"}, {Command: "show clock", Stdin: "conf t"}} {
		c.ID = id
		if _, err := execArg(t, a, c); err == nil {
			t.Errorf("accepted: %+v", c)
		}
	}
	if got := setParams(t, a, `{"op":"set","id":"`+id+`","mode":"exec"}`); !strings.Contains(got, "mode=exec (now exec)") {
		t.Fatalf("set: %q", got)
	}
	if got := fakeExec(t, a, id, "show vlan", "read", 0); got != "exit 0\nshow vlan" {
		t.Errorf("exec again: %q", got)
	}
}

func TestShellBatch(t *testing.T) {
	a, id := fakeLogin(t, "rgos", false)
	// auto: "configure terminal" moves the login to a shell by itself
	got, err := execArg(t, a, loginArgs{ID: id, Command: "configure terminal", Mode: "write",
		Stdin: "vlan 150\nname ESPD\nexit\nvlan 250\nname teachers\nend\n"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got, "exit 0 (shell), prompt QSW-6910#; 7 of 7 lines sent\n") || !strings.Contains(got, "QSW-6910(config-vlan)# name ESPD\nran name ESPD") {
		t.Errorf("batch: %q", got)
	}
	d, _ := devLogins.get(id)
	if _, ok := a.dlLearned()[d.learnKey()]; !ok {
		t.Error("the target was not remembered")
	}
	got, err = execArg(t, a, loginArgs{ID: id, Command: "show a", Stdin: "bad\nshow b"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got, "exit 1 (shell)") || !strings.Contains(got, "2 of 3 lines sent (stopped") {
		t.Errorf("stop at error: %q", got)
	}
}

func TestSetPromptAndIdle(t *testing.T) {
	a, id := fakeLogin(t, "linux", true)
	setParams(t, a, `{"op":"set","id":"`+id+`","prompt_regex":"^nothing-matches#$","idle_timeout_sec":"2"}`)
	if got := fakeExec(t, a, id, "show clock", "read", 30); !strings.Contains(got, "idle_timeout_sec") {
		t.Errorf("idle: %q", got)
	}
	setParams(t, a, `{"op":"set","id":"`+id+`","prompt_regex":"^\\(QSW-3310-test\\) #\\s*$"}`)
	if got := fakeExec(t, a, id, "show clock", "read", 0); got != "exit 0 (shell), prompt (QSW-3310-test) #\nout of show clock" {
		t.Errorf("prompt: %q", got)
	}
	// the shell was the connection itself: leaving it signs in again with the stored password
	setParams(t, a, `{"op":"set","id":"`+id+`","mode":"exec"}`)
	if got := fakeExec(t, a, id, "uptime", "read", 0); got != "exit 0\nuptime" {
		t.Errorf("exec after shell: %q", got)
	}
}

func TestConnParams(t *testing.T) {
	var x loginArgs
	// a client with a stale schema sends numbers and booleans as strings
	if err := decode(json.RawMessage(`{"op":"request","mode":"shell","cols":"120","pty":"false","profile":"qtech-rgos","host_key_algs":"+ssh-dss","kex":"curve25519-sha256"}`), &x); err != nil {
		t.Fatal(err)
	}
	p, err := x.params()
	if err != nil || *p.Cols != 120 || *p.PTY {
		t.Fatalf("%+v %v", p, err)
	}
	a := &App{cfg: &Config{}}
	base, _ := a.dlProfile("qtech-rgos")
	m := base.merge(p)
	if m.Mode != "shell" || m.PromptRegex == "" || *m.Cols != 120 || m.Profile != "qtech-rgos" {
		t.Errorf("merge: %+v", m)
	}
	o := strings.Join(m.algOpts(), " ")
	if !strings.Contains(o, "HostKeyAlgorithms=+ssh-rsa,ssh-dss") || !strings.Contains(o, "KexAlgorithms=curve25519-sha256 ") {
		t.Errorf("algorithms: %s", o)
	}
	for _, bad := range []dlParams{{Mode: "telnet"}, {connParams: connParams{Kex: "a b"}}, {connParams: connParams{Ciphers: "x,-oProxyCommand=y z"}},
		{connParams: connParams{PromptRegex: "("}}, {connParams: connParams{PromptRegex: ".*"}}, {connParams: connParams{Term: "a;b"}}, {TimeoutSec: 601}} {
		if bad.validate() == nil {
			t.Errorf("accepted: %+v", bad)
		}
	}
	for name, pr := range dlProfiles {
		if err := pr.validate(); err != nil {
			t.Errorf("profile %s: %v", name, err)
		}
	}
	for prompt, profile := range map[string]string{"(QSW-3310-lab) # ": "qtech-fastpath", "(QSW-3310-lab) (Vlan)#": "qtech-fastpath",
		"(QSW-3310-lab) (Interface 0/1)#": "qtech-fastpath", "QSW-6910(config-vlan)#": "qtech-rgos", "QSR#": "qtech-qsr"} {
		s := &devShell{o: dlProfiles[profile].shOpts()}
		if !s.atPrompt([]byte("x\r\n" + prompt)) {
			t.Errorf("%s does not match %q", profile, prompt)
		}
	}
}

// A terminal size needs a new shell; on Linux its stdin is then a local terminal of that size.
func TestShellWithSize(t *testing.T) {
	a, id := fakeLogin(t, "linux", false)
	setParams(t, a, `{"op":"set","id":"`+id+`","mode":"shell","cols":120,"rows":0}`)
	if got := fakeExec(t, a, id, "show clock", "read", 0); got != "exit 0 (shell), prompt (QSW-3310-test) #\nout of show clock" {
		t.Errorf("%q", got)
	}
}
