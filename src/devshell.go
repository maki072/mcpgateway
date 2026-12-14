package main

// Shell mode of a device login. Some devices (switch and router firmware) cannot run a command on a channel of
// its own: they refuse the channel ("open failed: administratively prohibited"), ignore the command and hang, or
// close it with only their prompt. For them the connection itself opens one interactive shell and commands are
// typed into it, the output being read from the command's echo up to the next prompt.

import (
	"context"
	"errors"
	"io"
	"os/exec"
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
	// a yes/no question: nothing else can follow it, so it is returned sooner than a line merely ending in ? or :
	shConfirmRe = regexp.MustCompile(`(?i)(\(y(es)?[/|]no?\)|\[(confirm|y/n|yes/no)\]|are you sure[^\r\n]*)[ ?:.]*$`)
	shCliErrRe  = regexp.MustCompile(`(?im)^\s*(% ?(invalid|incomplete|unknown|ambiguous|unrecognized)|error:|command not found|incomplete command)`)
)

const shQuiet = 700 * time.Millisecond // a prompt counts once the device has been silent this long

var (
	shNoEcho  = 8 * time.Second // a device that does not echo: take the prompt after this much silence
	shConfirm = 1500 * time.Millisecond
	shAsk     = 5 * time.Second
)

// shSquash drops spaces and control characters, so a redrawn or wrapped echo still compares equal.
func shSquash(s string) string {
	return strings.Map(func(r rune) rune {
		if r <= 32 {
			return -1
		}
		return r
	}, shAnsiRe.ReplaceAllString(s, ""))
}

// shEchoKey is what identifies the echo of a typed line.
func shEchoKey(line string) string {
	k := []rune(shSquash(line))
	return string(k[:min(len(k), 20)])
}

type devShell struct {
	in   io.Writer
	cmd  sync.Mutex    // one command at a time
	proc *exec.Cmd     // set when the shell is a channel on the master connection, not the connection itself
	done chan struct{} // closed when the shell's ssh exits

	mu     sync.Mutex
	buf    []byte
	last   time.Time // of the last output
	o      shOpts
	prompt string // the last one seen
}

// shOpts is how the CLI of this device is read; zero values mean the defaults.
type shOpts struct {
	prompt, pager, confirm *regexp.Regexp
	noPager                bool
	newline                string
	idle                   time.Duration
}

func (p dlParams) shOpts() shOpts {
	o := shOpts{noPager: p.Pager == "none", newline: map[string]string{"crlf": "\r\n", "lf": "\n"}[p.Newline],
		idle: time.Duration(p.IdleTimeoutSec) * time.Second}
	compile := func(s string) *regexp.Regexp {
		if s == "" {
			return nil
		}
		re, _ := regexp.Compile(s) // validated before it was stored
		return re
	}
	o.prompt, o.pager, o.confirm = compile(p.PromptRegex), compile(p.PagerRegex), compile(p.ConfirmRegex)
	return o
}

func (o shOpts) filled() shOpts {
	if o.prompt == nil {
		o.prompt = shPromptRe
	}
	if o.pager == nil {
		o.pager = shMoreRe
	}
	if o.confirm == nil {
		o.confirm = shConfirmRe
	}
	if o.newline == "" {
		o.newline = "\r"
	}
	return o
}

func (s *devShell) setOpts(o shOpts) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.o = o
}

func (s *devShell) opts() shOpts {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.o.filled()
}

func (s *devShell) lastPrompt() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.prompt
}

func (s *devShell) setPrompt(p string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prompt = p
}

// atPrompt: the screen ends with a prompt.
func (s *devShell) atPrompt(out []byte) bool {
	return s.opts().prompt.MatchString(shAnsiRe.ReplaceAllString(lastLine(out), ""))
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
	// let late output (the prompt after sign-in, the tail of the previous command) arrive, then drop it
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if _, silent := s.peek(); silent >= 300*time.Millisecond {
			break
		}
	}
	s.mu.Lock()
	s.buf = s.buf[:0]
	s.mu.Unlock()
	key := shEchoKey(line)
	echoed := key == ""
	o := s.opts()
	if _, err := io.WriteString(s.in, line+o.newline); err != nil {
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
		// until the echo shows up, a prompt on the screen is an old one, not the end of this command
		echoed = echoed || strings.Contains(shSquash(string(b[:min(len(b), 8192+2*len(line))])), key)
		tail := shAnsiRe.ReplaceAllString(lastLine(b), "")
		switch {
		case !o.noPager && o.pager.MatchString(tail): // pager: ask for the next page
			s.mu.Lock()
			if loc := o.pager.FindIndex(s.buf); loc != nil {
				s.buf = s.buf[:loc[0]]
			}
			s.mu.Unlock()
			_, _ = io.WriteString(s.in, " ")
		case silent < shQuiet || len(b) == 0 || (!echoed && silent < shNoEcho):
		case o.prompt.MatchString(tail) && strings.ContainsAny(string(b), "\r\n"):
			s.setPrompt(strings.TrimSpace(tail))
			return shClean(string(b[:len(b)-len(lastLine(b))]), line), strings.TrimSpace(tail), "", nil
		case (silent > shConfirm && o.confirm.MatchString(tail)) || (silent > shAsk && shAskRe.MatchString(tail)):
			return shClean(string(b), line), "", "waiting_for_input: the device asks a question, send the answer as the next command", nil
		case o.idle > 0 && silent > o.idle && len(b) > 0:
			return shClean(string(b), line), "", "no prompt, the device is silent (idle_timeout_sec)", nil
		}
	}
}

// shClean removes terminal control sequences and everything up to the echoed command.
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
	if key := shEchoKey(echo); key != "" { // a stale prompt may precede the echo
		for i := range min(len(out), 5) {
			if strings.Contains(shSquash(out[i]), key) {
				out = out[i+1:]
				break
			}
		}
	}
	return strings.Trim(strings.Join(out, "\n"), "\n")
}
