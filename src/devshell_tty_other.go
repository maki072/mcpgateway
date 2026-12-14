//go:build !linux

package main

import (
	"io"
	"os/exec"
)

// shellStdin feeds the shell through a pipe; a terminal size is only set on Linux (the rest are development builds).
func shellStdin(cmd *exec.Cmd, _ bool, _, _ *int) (io.Writer, func(), error) {
	in, err := cmd.StdinPipe()
	return in, func() {}, err
}
