package main

// Shell mode of a device login. Some devices (switch and router firmware) refuse a session channel on an
// authenticated connection ("open failed: administratively prohibited"), so ssh's connection sharing
// cannot run commands there. For them the connection itself opens one interactive shell and commands are
// typed into it, the output being read up to the next prompt.

import (
	"context"
	"errors"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	shPromptRe = regexp.MustCompile(`^.{0,100}[#>$%] ?$`)
	shAskRe    = regexp.MustCompile(`(?i)([?:\]]|\(y(es)?/n(o)?\)) ?$`)
	shMoreRe   = regexp.MustCompile(`(?i) ?-{2,} ?more ?-{2,}[^\n]{0,40}$`)
	shAnsiRe   = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]|\x1b[()=>][A-Z0-9]?`)
)

const shQuiet = 700 * time.Millisecond // a prompt counts once the device has been silent this long

type devShell struct {
	in  io.Writer
	cmd sync.Mutex // one command at a time

	mu   sync.Mutex
	buf  []byte
	last time.Time // of the last output
}

// Write collects the device's output (ssh's stdout).
func (s *devShell) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last = time.Now()
	if room := dlMaxPage - len(s.buf); room > 0 {
		s.buf = append(s.buf, p[:min(room, len(p))]...)
	} else { // keep the end: the prompt is there
		s.buf = append(s.buf[len(s.buf)/2:], p...)
	}
	return len(p), nil
}

func lastLine(b []byte) string {
	s := string(b)
	return s[strings.LastIndexAny(s, "\r\n")+1:]
}

func (s *devShell) peek() (out []byte, silent time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.buf...), time.Since(s.last)
}

// run types one line and returns what the device printed up to the next prompt, without the echo and the
// prompt. note is set when the output ended some other way.
func (s *devShell) run(ctx context.Context, line string, done <-chan struct{}) (out, prompt, note string, err error) {
	s.cmd.Lock()
	defer s.cmd.Unlock()
	s.mu.Lock()
	s.buf = s.buf[:0]
	s.mu.Unlock()
	if _, err := io.WriteString(s.in, line+"\r"); err != nil {
		return "", "", "", errors.New("the shell is closed")
	}
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-done:
			b, _ := s.peek()
			return shClean(string(b), line), "", "the device closed the session", nil
		case <-ctx.Done():
			b, _ := s.peek()
			_, _ = io.WriteString(s.in, "\x03")
			return shClean(string(b), line), "", "timeout, Ctrl+C sent", nil
		case <-tick.C:
		}
		b, silent := s.peek()
		tail := shAnsiRe.ReplaceAllString(lastLine(b), "")
		switch {
		case shMoreRe.MatchString(tail): // pager: ask for the next page
			s.mu.Lock()
			if loc := shMoreRe.FindIndex(s.buf); loc != nil {
				s.buf = s.buf[:loc[0]]
			}
			s.mu.Unlock()
			_, _ = io.WriteString(s.in, " ")
		case silent < shQuiet || len(b) == 0:
		case shPromptRe.MatchString(tail) && strings.ContainsAny(string(b), "\r\n"):
			return shClean(string(b[:len(b)-len(lastLine(b))]), line), strings.TrimSpace(tail), "", nil
		case silent > 5*time.Second && shAskRe.MatchString(tail):
			return shClean(string(b), line), "", "the device waits for an answer: send it as the next command", nil
		}
	}
}

// shClean removes terminal control sequences and the echoed command.
func shClean(s, echo string) string {
	s = shAnsiRe.ReplaceAllString(s, "")
	var out []string
	for _, l := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		l = strings.TrimRight(l, "\r")
		if i := strings.LastIndexByte(l, '\r'); i >= 0 { // the line was redrawn (pager)
			l = l[i+1:]
		}
		var r []rune
		for _, c := range l {
			switch {
			case c == '\b':
				if len(r) > 0 {
					r = r[:len(r)-1]
				}
			case c >= 32 || c == '\t':
				r = append(r, c)
			}
		}
		out = append(out, string(r))
	}
	if len(out) > 0 && echo != "" && strings.Contains(out[0], echo[:min(len(echo), 20)]) {
		out = out[1:]
	}
	return strings.Trim(strings.Join(out, "\n"), "\n")
}
