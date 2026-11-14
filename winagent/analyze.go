package main

import (
	"bufio"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed analyzer.ps1
var analyzerSrc []byte

type Arg struct {
	T string `json:"t"` // param | str | xstr | block | var | splat | expr
	V string `json:"v"`
}

type Cmd struct {
	Name     string `json:"name"`     // as written
	Resolved string `json:"resolved"` // cmdlet name after alias resolution, or application base name
	Kind     string `json:"kind"`     // Cmdlet Function Application Block Dynamic Qualified Path Unknown ...
	Module   string `json:"module"`
	Op       string `json:"op"`
	Text     string `json:"text"`
	Sys      bool   `json:"sys"` // ships with Windows (module or binary under %windir%)
	Args     []Arg  `json:"args"`
}

type Redir struct {
	To      string `json:"to"`
	Literal bool   `json:"literal"`
	Append  bool   `json:"append"`
}

type Method struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Static bool   `json:"static"`
}

type Analysis struct {
	Fatal     string   `json:"fatal"`
	Errors    []string `json:"errors"`
	Commands  []Cmd    `json:"commands"`
	Redirs    []Redir  `json:"redirs"`
	Methods   []Method `json:"methods"`
	Types     []string `json:"types"`
	Assigns   []string `json:"assigns"`
	DriveVars []string `json:"drivevars"`
	Features  []string `json:"features"`
}

// Analyzer keeps one PowerShell process that only parses command text (it never runs it).
type Analyzer struct {
	mu     sync.Mutex
	ps     string
	script string
	cmd    *exec.Cmd
	in     io.WriteCloser
	out    *bufio.Reader
}

func newAnalyzer(ps, dir string) (*Analyzer, error) {
	p := filepath.Join(dir, "analyzer.ps1")
	if err := os.WriteFile(p, append([]byte{0xEF, 0xBB, 0xBF}, analyzerSrc...), 0o600); err != nil {
		return nil, err
	}
	return &Analyzer{ps: ps, script: p}, nil
}

func (a *Analyzer) start() error {
	c := exec.Command(a.ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", a.script)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	in, err := c.StdinPipe()
	if err != nil {
		return err
	}
	out, err := c.StdoutPipe()
	if err != nil {
		return err
	}
	if err := c.Start(); err != nil {
		return err
	}
	a.cmd, a.in, a.out = c, in, bufio.NewReaderSize(out, 1<<20)
	return nil
}

func (a *Analyzer) stop() {
	if a.cmd != nil {
		_ = a.in.Close()
		_ = a.cmd.Process.Kill()
		_ = a.cmd.Wait()
		a.cmd = nil
	}
}

func (a *Analyzer) Close() {
	a.mu.Lock()
	a.stop()
	a.mu.Unlock()
}

// Analyze fails closed: any trouble with the parser process is an error, never an empty result.
func (a *Analyzer) Analyze(src string) (*Analysis, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var last error
	for try := 0; try < 2; try++ {
		if a.cmd == nil {
			if err := a.start(); err != nil {
				return nil, fmt.Errorf("analyzer start: %w", err)
			}
		}
		res, err := a.roundTrip(src)
		if err == nil {
			return res, nil
		}
		last = err
		a.stop()
	}
	return nil, fmt.Errorf("analyzer: %w", last)
}

func (a *Analyzer) roundTrip(src string) (*Analysis, error) {
	if _, err := io.WriteString(a.in, base64.StdEncoding.EncodeToString([]byte(src))+"\n"); err != nil {
		return nil, err
	}
	type reply struct {
		line string
		err  error
	}
	ch := make(chan reply, 1)
	go func() {
		l, err := a.out.ReadString('\n')
		ch <- reply{l, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		var res Analysis
		if err := json.Unmarshal([]byte(strings.TrimPrefix(r.line, "\xef\xbb\xbf")), &res); err != nil {
			return nil, err
		}
		if res.Fatal != "" {
			return nil, errors.New(res.Fatal)
		}
		return &res, nil
	case <-time.After(60 * time.Second):
		return nil, errors.New("timeout")
	}
}
