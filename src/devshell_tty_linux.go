package main

import (
	"io"
	"os"
	"os/exec"
	"strconv"

	"golang.org/x/sys/unix"
)

// shellStdin feeds the shell through a pipe. ssh asks the device for a terminal of the size of its own stdin, so
// when cols or rows are given the stdin is a local pseudo-terminal of that size (raw: nothing is echoed or
// translated on the way). cleanup is for after ssh has exited.
func shellStdin(cmd *exec.Cmd, tty bool, cols, rows *int) (io.Writer, func(), error) {
	if !tty || cols == nil && rows == nil {
		in, err := cmd.StdinPipe()
		return in, func() {}, err
	}
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	var s *os.File
	fail := func(err error) (io.Writer, func(), error) {
		_ = m.Close()
		if s != nil {
			_ = s.Close()
		}
		return nil, nil, err
	}
	fd := int(m.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		return fail(err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		return fail(err)
	}
	if s, err = os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|unix.O_NOCTTY, 0); err != nil {
		return fail(err)
	}
	t, err := unix.IoctlGetTermios(int(s.Fd()), unix.TCGETS)
	if err != nil {
		return fail(err)
	}
	t.Iflag &^= unix.ICRNL | unix.INLCR | unix.IGNCR | unix.IXON
	t.Lflag &^= unix.ECHO | unix.ICANON | unix.ISIG | unix.IEXTEN
	if err := unix.IoctlSetTermios(int(s.Fd()), unix.TCSETS, t); err != nil {
		return fail(err)
	}
	ws := &unix.Winsize{Col: 200}
	if cols != nil {
		ws.Col = uint16(*cols)
	}
	if rows != nil {
		ws.Row = uint16(*rows)
	}
	if err := unix.IoctlSetWinsize(int(s.Fd()), unix.TIOCSWINSZ, ws); err != nil {
		return fail(err)
	}
	cmd.Stdin = s
	return m, func() { _ = m.Close(); _ = s.Close() }, nil
}
