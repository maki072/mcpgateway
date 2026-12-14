package main

import (
	"io"
	"os/exec"
	"testing"
)

// The terminal that carries cols/rows to ssh: its size is what was asked for, and bytes pass unchanged.
func TestShellStdinTerminal(t *testing.T) {
	cols, rows := 120, 0
	for _, c := range []struct{ name, script, send, want string }{
		{"size", "stty size", "", "0 120\n"},
		{"raw", "head -c 4", "ab\r\n", "ab\r\n"},
	} {
		cmd := exec.Command("/bin/sh", "-c", c.script)
		in, cleanup, err := shellStdin(cmd, true, &cols, &rows)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(in, c.send)
		out, err := cmd.Output()
		cleanup()
		if err != nil || string(out) != c.want {
			t.Errorf("%s: %q %v", c.name, out, err)
		}
	}
}
