package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeSSH stands in for the ssh binary; the device's address picks how it behaves.
func fakeSSH(args []string) int {
	batch, master := slices.Contains(args, "BatchMode=yes"), slices.Contains(args, "-N")
	if batch && slices.Contains(args, "-tt") { // a shell as one more channel: no command after the address
		batch = false
	}
	if batch { // a command on a channel of its own: ... addr -- command
		if args[len(args)-2] != "--" {
			fmt.Println("no -- before the command")
			return 2
		}
		addr, cmd := args[len(args)-3], args[len(args)-1]
		switch addr {
		case "fastpath": // QSW-3310 through connection sharing: only the prompt, no exit status
			fmt.Print("\r\n(QSW-3310-test) # ")
			return 255
		case "fastpath-hang": // the same device asked directly: silence, the channel stays open
			time.Sleep(time.Hour)
		case "qsr":
			fmt.Fprintln(os.Stderr, "mux_client_request_session: session request failed: Session open refused by peer")
			return 255
		}
		fmt.Println(strings.TrimPrefix(cmd, "echo "))
		if cmd == "false" {
			return 1
		}
		return 0
	}
	addr := args[len(args)-1]
	if master {
		for _, a := range args {
			if p, ok := strings.CutPrefix(a, "ControlPath="); ok {
				_ = os.WriteFile(p, nil, 0o600)
			}
		}
		time.Sleep(time.Hour)
	}
	prompt := "(QSW-3310-test) #"
	if addr == "rgos" {
		prompt = "QSW-6910#"
	}
	if addr == "qsr" {
		prompt = "router#"
	}
	fmt.Print("\r\n" + prompt + " ")
	var line []byte
	b := make([]byte, 1)
	pages, first := 0, true
	for {
		if _, err := os.Stdin.Read(b); err != nil {
			return 0
		}
		if pages > 0 && b[0] == ' ' {
			pages--
			fmt.Print("\r                      \r")
			if pages > 0 {
				fmt.Printf("page%d\r\n--More-- or (q)uit", 3-pages)
			} else {
				fmt.Print("page3\r\n\r\n" + prompt)
			}
			continue
		}
		if b[0] != '\r' {
			line = append(line, b[0])
			continue
		}
		cmd := string(line)
		line = line[:0]
		if cmd == "" { // the Enter sent at sign-in is answered late: a stale prompt in front of the first command
			if first && addr != "rgos" {
				first = false
				go func() { time.Sleep(2200 * time.Millisecond); fmt.Print("\r\n" + prompt + " ") }()
			}
			continue
		}
		if addr == "rgos" { // configuration modes that last as long as the shell
			time.Sleep(100 * time.Millisecond)
			switch {
			case cmd == "configure terminal":
				prompt = "QSW-6910(config)#"
			case strings.HasPrefix(cmd, "vlan "):
				prompt = "QSW-6910(config-vlan)#"
			case cmd == "end":
				prompt = "QSW-6910#"
			}
			if cmd == "bad" {
				fmt.Print(cmd + "\r\n% Invalid input\r\n" + prompt)
			} else {
				fmt.Print(cmd + "\r\nran " + cmd + "\r\n" + prompt)
			}
			continue
		}
		time.Sleep(2 * time.Second) // a slow device: the old prompt has time to look like the end
		echo := cmd + "\r\n\r\n"
		switch cmd {
		case "logout":
			return 255
		case "show long":
			pages = 2
			fmt.Print(echo + "page1\r\n--More-- or (q)uit")
		case "write":
			fmt.Print(echo + "Are you sure to overwrite /flash/startup (Yes|No)?")
		case "bad":
			fmt.Print(echo + "% Invalid input detected at '^' marker.\r\n\r\n" + prompt)
		case "slow":
			fmt.Print(echo + "started\r\n")
		default:
			fmt.Print(echo + "out of " + cmd + "\r\n\r\n" + prompt)
		}
	}
}

func fakeLogin(t *testing.T, addr string, shell bool) (*App, string) {
	t.Helper()
	a := &App{cfg: &Config{SSHBin: os.Args[0], StateFile: filepath.Join(t.TempDir(), "state")}}
	d := &devLogin{dlInfo: dlInfo{ID: "T" + addr + t.Name(), Kind: "ssh", User: "admin", Target: addr, State: "pending", Minutes: 5, Created: time.Now()},
		addr: addr, port: 22, useShell: shell}
	devLogins.mu.Lock()
	devLogins.m[d.ID] = d
	devLogins.mu.Unlock()
	t.Cleanup(func() {
		_, _ = a.dlEnd(d.ID, "closed")
		devLogins.mu.Lock()
		delete(devLogins.m, d.ID)
		devLogins.mu.Unlock()
	})
	if _, err := a.dlApprove(d.ID, "", "pw", "", ""); err != nil {
		t.Skip("cannot open the fake session:", err)
	}
	return a, d.ID
}

func fakeExec(t *testing.T, a *App, id, cmd, mode string, timeout int) string {
	t.Helper()
	res, err := a.dlExec(context.Background(), loginArgs{ID: id, Command: cmd, Mode: mode, TimeoutSec: timeout,
		Reason: "test of the shell mode", BackupNote: "nothing to back up"})
	if err != nil {
		t.Fatalf("%s: %v", cmd, err)
	}
	return res
}

func TestDeviceWithoutExec(t *testing.T) {
	old := dlProbeWait
	dlProbeWait = 2 * time.Second
	t.Cleanup(func() { dlProbeWait = old })
	for _, addr := range []string{"fastpath", "fastpath-hang"} {
		t.Run(addr, func(t *testing.T) {
			a, id := fakeLogin(t, addr, false)
			ok := "exit 0 (shell), prompt (QSW-3310-test) #\n"
			for _, c := range []string{"show clock", "show vlan"} { // the first one right after sign-in
				if got := fakeExec(t, a, id, c, "read", 0); got != ok+"out of "+c {
					t.Errorf("%s: %q", c, got)
				}
			}
			if addr != "fastpath" {
				return
			}
			if got := fakeExec(t, a, id, "show long", "read", 0); got != ok+"page1\npage2\npage3" {
				t.Errorf("pager: %q", got)
			}
			if got := fakeExec(t, a, id, "bad", "read", 0); !strings.HasPrefix(got, "exit 1 (shell)") || !strings.Contains(got, "Invalid input") {
				t.Errorf("error: %q", got)
			}
			if got := fakeExec(t, a, id, "slow", "read", 3); !strings.Contains(got, "timeout") || !strings.HasSuffix(got, "started") {
				t.Errorf("timeout: %q", got)
			}
			if got := fakeExec(t, a, id, "show clock", "read", 0); got != ok+"out of show clock" {
				t.Errorf("after timeout: %q", got)
			}
			if got := fakeExec(t, a, id, "logout", "read", 0); !strings.Contains(got, "closed the session") {
				t.Errorf("logout: %q", got)
			}
			if got := fakeExec(t, a, id, "show clock", "read", 0); got != ok+"out of show clock" {
				t.Errorf("after logout: %q", got)
			}
		})
	}
}

func TestDeviceQuestion(t *testing.T) {
	a, id := fakeLogin(t, "qsr", false)
	if got := fakeExec(t, a, id, "write", "write", 0); !strings.Contains(got, "waiting_for_input") || !strings.HasSuffix(got, "(Yes|No)?") {
		t.Errorf("question: %q", got)
	}
	if got := fakeExec(t, a, id, "Yes", "write", 0); got != "exit 0 (shell), prompt router#\nout of Yes" {
		t.Errorf("answer: %q", got)
	}
}

func TestShellAsRequested(t *testing.T) {
	a, id := fakeLogin(t, "linux", true)
	if got := fakeExec(t, a, id, "show clock", "read", 0); !strings.HasPrefix(got, "exit 0 (shell)") {
		t.Errorf("%q", got)
	}
}

func TestDeviceWithExec(t *testing.T) {
	a, id := fakeLogin(t, "linux", false)
	if got := fakeExec(t, a, id, "uptime", "read", 0); got != "exit 0\nuptime" {
		t.Errorf("%q", got)
	}
	if got := fakeExec(t, a, id, "false", "read", 0); !strings.HasPrefix(got, "exit 1\n") {
		t.Errorf("%q", got)
	}
}

func TestExecRefused(t *testing.T) {
	for _, c := range []struct {
		out, errs string
		code      int
		timeout   bool
		refused   bool
	}{
		{"mcpgw-probe\n", "", 0, false, false},
		{"% Unknown command.\n", "", 0, false, false},
		{"", "", 0, false, false},
		{"", "", 127, false, false},
		{"", "Connection reset", 255, false, false},
		{"\r\n(QSW-3310-test) # ", "", 255, false, true},
		{"", "", -1, true, true},
		{"", "", 255, false, true},
		{"", "Session open refused by peer", 255, false, true},
	} {
		if got := dlExecRefused(c.out, c.errs, c.code, c.timeout); got != c.refused {
			t.Errorf("%+v: %v", c, got)
		}
	}
}
