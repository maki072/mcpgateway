package main

// Connection parameters of an SSH device login: what the assistant may choose at op=request and change on an
// open session with op=set. Named profiles (built in, plus login_profiles of the config) bundle them per device
// family; login_targets and the learned targets file pick a profile or shell mode by the device's address.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

type connParams struct {
	PTY               *bool  `json:"pty,omitempty"`
	Term              string `json:"term,omitempty"`
	Cols              *int   `json:"cols,omitempty"`
	Rows              *int   `json:"rows,omitempty"`
	PromptRegex       string `json:"prompt_regex,omitempty"`
	Pager             string `json:"pager,omitempty"` // auto | none | space
	PagerRegex        string `json:"pager_regex,omitempty"`
	ConfirmRegex      string `json:"confirm_regex,omitempty"`
	Newline           string `json:"newline,omitempty"` // cr | crlf | lf
	Kex               string `json:"kex,omitempty"`
	HostKeyAlgs       string `json:"host_key_algs,omitempty"`
	Ciphers           string `json:"ciphers,omitempty"`
	MACs              string `json:"macs,omitempty"`
	ConnectTimeoutSec int    `json:"connect_timeout_sec,omitempty"`
	IdleTimeoutSec    int    `json:"idle_timeout_sec,omitempty"`
	KeepaliveSec      int    `json:"keepalive_sec,omitempty"`
	Profile           string `json:"profile,omitempty"`
}

// dlParams is a whole set: a stored session's, or a profile.
type dlParams struct {
	Mode       string `json:"mode,omitempty"`        // auto | shell | exec
	TimeoutSec int    `json:"timeout_sec,omitempty"` // default of op=exec
	connParams
}

// Built-in profiles. Old algorithms are allowed for every device login anyway (dlAlgDefaults), so the profiles
// only say how to talk to the CLI.
var dlProfiles = map[string]dlParams{
	"qtech-rgos":     {Mode: "shell", connParams: connParams{PromptRegex: `^[\w.\-]+(\([\w\-/ ]+\))?[#>]\s*$`, Pager: "auto"}},
	"qtech-fastpath": {Mode: "shell", connParams: connParams{PromptRegex: `^\([^()]+\) ?(\([^()]*\))?\s?[#>]\s*$`, Pager: "auto"}},
	"qtech-qsr":      {Mode: "shell", connParams: connParams{PromptRegex: `^[\w.\-]+(\([\w\-/ ]+\))?[#>]\s*$`, Pager: "auto"}},
	"linux":          {Mode: "exec"},
}

// dlAlgDefaults: devices that take a password are often old (switch and router firmware); their algorithms are
// allowed on top of the modern defaults, which are still preferred.
var dlAlgDefaults = []struct{ opt, val string }{
	{"HostKeyAlgorithms", "+ssh-rsa"},
	{"KexAlgorithms", "+diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1,diffie-hellman-group1-sha1"},
	{"Ciphers", "+aes128-cbc,aes256-cbc,3des-cbc"},
	{"MACs", "+hmac-sha1"},
}

// algOpts puts the session's lists into ssh options. "+x" adds to the defaults, anything else replaces them.
func (p dlParams) algOpts() []string {
	var args []string
	for i, v := range []string{p.HostKeyAlgs, p.Kex, p.Ciphers, p.MACs} {
		def := dlAlgDefaults[i].val
		switch {
		case v == "":
			v = def
		case v[0] == '+':
			v = def + "," + v[1:]
		}
		args = append(args, "-o", dlAlgDefaults[i].opt+"="+v)
	}
	return args
}

// merge lays the set fields of over on top of p.
func (p dlParams) merge(over dlParams) dlParams {
	out := p
	b, _ := json.Marshal(over)
	if out.PTY != nil && over.PTY != nil { // do not write through the shared pointer
		out.PTY = nil
	}
	if out.Cols != nil && over.Cols != nil {
		out.Cols = nil
	}
	if out.Rows != nil && over.Rows != nil {
		out.Rows = nil
	}
	_ = json.Unmarshal(b, &out)
	return out
}

var (
	dlAlgRe  = regexp.MustCompile(`^[+^-]?[A-Za-z0-9@._-]+(,[A-Za-z0-9@._-]+)*$`)
	dlTermRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)
)

func (p dlParams) validate() error {
	if !slices.Contains([]string{"", "auto", "shell", "exec"}, p.Mode) {
		return errors.New("mode of a connection must be auto, shell or exec")
	}
	if !slices.Contains([]string{"", "auto", "none", "space"}, p.Pager) {
		return errors.New("pager must be auto, none or space")
	}
	if !slices.Contains([]string{"", "cr", "crlf", "lf"}, p.Newline) {
		return errors.New("newline must be cr, crlf or lf")
	}
	if p.Term != "" && !dlTermRe.MatchString(p.Term) {
		return errors.New("term: letters, digits and ._- only, up to 32")
	}
	for name, re := range map[string]string{"prompt_regex": p.PromptRegex, "pager_regex": p.PagerRegex, "confirm_regex": p.ConfirmRegex} {
		if len(re) > 300 {
			return errors.New(name + " is too long")
		}
		r, err := regexp.Compile(re)
		if err != nil {
			return fmt.Errorf("%s: %v", name, err)
		}
		if re != "" && r.MatchString("") {
			return errors.New(name + " must not match an empty line")
		}
	}
	for name, v := range map[string]string{"kex": p.Kex, "host_key_algs": p.HostKeyAlgs, "ciphers": p.Ciphers, "macs": p.MACs} {
		if v != "" && (len(v) > 500 || !dlAlgRe.MatchString(v)) {
			return errors.New(name + `: comma separated algorithm names, "+" in front to add to the defaults`)
		}
	}
	for _, n := range []struct {
		name   string
		v, max int
	}{{"connect_timeout_sec", p.ConnectTimeoutSec, 120}, {"idle_timeout_sec", p.IdleTimeoutSec, maxTimeout},
		{"keepalive_sec", p.KeepaliveSec, maxTimeout}, {"timeout_sec", p.TimeoutSec, maxTimeout}} {
		if n.v < 0 || n.v > n.max {
			return fmt.Errorf("%s must be 0..%d", n.name, n.max)
		}
	}
	for _, n := range []*int{p.Cols, p.Rows} {
		if n != nil && (*n < 0 || *n > 1000) {
			return errors.New("cols/rows must be 0..1000")
		}
	}
	return nil
}

// needsReconnect: these take effect only on a new connection or shell.
func (p dlParams) needsReconnect(q dlParams) bool {
	key := func(x dlParams) string {
		b, _ := json.Marshal([]any{x.PTY, x.Term, x.Cols, x.Rows, x.Kex, x.HostKeyAlgs, x.Ciphers, x.MACs, x.ConnectTimeoutSec, x.KeepaliveSec})
		return string(b)
	}
	return key(p) != key(q)
}

func (a *App) dlProfile(name string) (dlParams, error) {
	if p, ok := a.cfg.LoginProfiles[name]; ok {
		p.Profile = name
		return p, nil
	}
	if p, ok := dlProfiles[name]; ok {
		p.Profile = name
		return p, nil
	}
	var names []string
	for n := range dlProfiles {
		names = append(names, n)
	}
	for n := range a.cfg.LoginProfiles {
		if _, ok := dlProfiles[n]; !ok {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return dlParams{}, fmt.Errorf("unknown profile %q (known: %s)", name, strings.Join(names, ", "))
}

// ---- targets that were found to need a shell ----

var dlLearnMu sync.Mutex

func (d *devLogin) learnKey() string { return fmt.Sprintf("%d/%s:%d", d.viaID, d.addr, d.port) }

func (a *App) dlLearnedFile() string {
	return filepath.Join(filepath.Dir(a.cfg.StateFile), "devlogin_shell_targets.json")
}

func (a *App) dlLearned() map[string]string {
	m := map[string]string{}
	if b, err := os.ReadFile(a.dlLearnedFile()); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

// dlLearn remembers (or forgets) that the target takes commands only in a shell.
func (a *App) dlLearn(key string, shell bool) {
	dlLearnMu.Lock()
	defer dlLearnMu.Unlock()
	m := a.dlLearned()
	if _, ok := m[key]; ok == shell {
		return
	}
	if shell {
		m[key] = time.Now().Format("2006-01-02")
	} else {
		delete(m, key)
	}
	b, _ := json.Marshal(m)
	_ = os.WriteFile(a.dlLearnedFile(), b, 0o600) // losing it only costs one probe
}

// ---- device CLI rules (shell mode) ----

var (
	// commands that change a switch or router: they need mode=write
	shChangeRe = regexp.MustCompile(`(?i)^\s*(do\s+)?(conf\S*|vlan\b|no\s|wr\S*|rel\S*|del\S*|erase|copy|clear\s|boot\s)`)
	// and these allow_disruptive as well
	shDangerRe = regexp.MustCompile(`(?i)^\s*(do\s+)?(rel(o(a(d)?)?)?\b|erase\b|del(ete)?\b|format\b|clear\s+(config|startup|factory))`)
	// a prompt inside a configuration mode: (config-vlan)#, (Vlan)#, (Interface 0/1)#
	shConfigRe = regexp.MustCompile(`(?i)\((config|vlan|interface|line)`)
	shLookRe   = regexp.MustCompile(`(?i)^\s*(do\s+)?(sh(o(w)?)?\b|exit\b|end\b|help\b|\?)`)
	// in auto mode these move the login to a shell: on a channel of its own the mode they enter would be lost
	shEnterRe = regexp.MustCompile(`(?i)^\s*(conf[a-z]*\s+t[a-z]*|vlan\s+database)\s*$`)
)

// shCheck refuses a line that the mode of the call does not cover. atPrompt is the prompt it would be typed at.
func shCheck(line, mode string, allowDisruptive bool, atPrompt string) error {
	if mode != "write" {
		if shChangeRe.MatchString(line) {
			return fmt.Errorf("%q changes the device: use mode=write with reason and backup_note", clip(line, 80))
		}
		if shConfigRe.MatchString(atPrompt) && !shLookRe.MatchString(line) {
			return errors.New("the device is in configuration mode (" + atPrompt + "): only show/exit/end in mode=read, use mode=write")
		}
	} else if shDangerRe.MatchString(line) && !allowDisruptive {
		return fmt.Errorf("%q can restart the device or destroy data: repeat with allow_disruptive=true only if the backup and rollback plan are in place", clip(line, 80))
	}
	return nil
}

// describeParams is the second line of op=status. d.mu must be held.
func (d *devLogin) describeParams() string {
	p := d.p
	or := func(v, def string) string {
		if v == "" {
			return def
		}
		return v
	}
	num := func(n *int) string {
		if n == nil {
			return "default"
		}
		return fmt.Sprint(*n)
	}
	transport := "exec"
	if d.useShell {
		transport = "shell"
	} else if or(p.Mode, "auto") == "auto" && !d.probed {
		transport = "not yet known"
	}
	s := fmt.Sprintf("params: mode=%s (now %s), profile=%s, timeout_sec=%d", or(p.Mode, "auto"), transport, or(p.Profile, "none"), orInt(p.TimeoutSec, defTimeout))
	if d.useShell || p.Mode == "shell" {
		s += fmt.Sprintf(", pty=%t, term=%s, cols=%s, rows=%s, newline=%s, pager=%s, prompt_regex=%s",
			p.PTY == nil || *p.PTY, or(p.Term, "vt100"), num(p.Cols), num(p.Rows), or(p.Newline, "cr"), or(p.Pager, "auto"), or(p.PromptRegex, shPromptRe.String()))
		if p.PagerRegex != "" {
			s += ", pager_regex=" + p.PagerRegex
		}
		if p.ConfirmRegex != "" {
			s += ", confirm_regex=" + p.ConfirmRegex
		}
		if p.IdleTimeoutSec > 0 {
			s += fmt.Sprintf(", idle_timeout_sec=%d", p.IdleTimeoutSec)
		}
		if d.shell != nil && d.shell.lastPrompt() != "" {
			s += ", at prompt " + d.shell.lastPrompt()
		}
	}
	for _, kv := range [][2]string{{"host_key_algs", p.HostKeyAlgs}, {"kex", p.Kex}, {"ciphers", p.Ciphers}, {"macs", p.MACs}} {
		if kv[1] != "" {
			s += ", " + kv[0] + "=" + kv[1]
		}
	}
	return s + "; mcpgw " + version
}

func orInt(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}
