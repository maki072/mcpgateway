package main

import (
	"bufio"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Device logins (tool "login"). Claude never sees or types a device password: it files a request,
// the user signs in on /ui (tab «Входы», works from a phone), and the gateway authenticates itself and
// keeps the session. Claude gets only the request id and works through login op=exec / op=http.
// Secrets live in memory only (gone on restart or when the session ends), are never logged or returned,
// and are masked in every output. Nothing is installed on the device.
//
// SSH: password or keyboard-interactive (with a one-time code if the device asks) for one master
// connection; commands reuse it (ControlMaster). sudo (password through stdin) or su (root password on a
// pty) on demand. A dropped connection is re-established with the stored password, unless the login
// needed a one-time code: then the user signs in again.
// Web: basic, digest, a token or API key in a header, an HTML form (hidden fields such as CSRF tokens are
// carried over) or a JSON login (cookie, or a token taken from the answer). Requests reach only the origin
// of the login.

const (
	dlPendingTTL = 15 * time.Minute // a request waits this long for the user
	dlKeep       = 24 * time.Hour   // finished requests stay listed this long
	dlDefMinutes = 30
	dlMaxMinutes = 480
	dlMaxOpen    = 20
	dlMaxTries   = 5
	dlMaxPage    = 1 << 20
	dlMaxBatch   = 200 // stdin lines of a shell command
)

var (
	dlUserRe  = regexp.MustCompile(`^[A-Za-z0-9._@\\-]{1,64}$`)
	dlFieldRe = regexp.MustCompile(`^[A-Za-z0-9_.\[\]:-]{1,64}$`)
	dlAuths   = map[string]bool{"basic": true, "digest": true, "bearer": true, "header": true, "form": true, "json": true}
)

// dlInfo is what Claude and the page see.
type dlInfo struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind"` // ssh | web
	Target     string    `json:"target"`
	Via        string    `json:"via,omitempty"` // pc-<id> whose agent relays the connection
	User       string    `json:"user,omitempty"`
	Reason     string    `json:"reason"`
	Auth       string    `json:"auth,omitempty"` // web
	LoginURL   string    `json:"login_url,omitempty"`
	UserField  string    `json:"user_field,omitempty"`
	PassField  string    `json:"pass_field,omitempty"`
	TokenPath  string    `json:"token_path,omitempty"`
	HeaderName string    `json:"header_name,omitempty"`
	Insecure   bool      `json:"insecure_tls,omitempty"`
	Elevate    string    `json:"elevate,omitempty"` // ssh: sudo | su
	OTP        bool      `json:"otp,omitempty"`     // ssh: the device asks for a one-time code
	Minutes    int       `json:"minutes"`
	State      string    `json:"state"` // pending | active | failed | dropped | denied | closed | expired
	Note       string    `json:"note,omitempty"`
	Tries      int       `json:"tries"`
	Created    time.Time `json:"created"`
	Expires    time.Time `json:"expires,omitempty"`
}

type devLogin struct {
	dlInfo
	mu              sync.Mutex
	pass, elev, otp string
	addr            string // ssh: resolved IP
	port            int
	viaID           int       // >0: connect through the agent of pc-<viaID>
	dir             string    // ssh: private temp dir with the control and askpass sockets
	shell           *devShell // set when the device runs commands only in one interactive shell (devshell.go)
	useShell        bool
	p               dlParams // connection parameters (devparams.go)
	probed          bool     // it is known whether the device runs commands on channels of their own
	master          *exec.Cmd
	done            chan struct{} // closed when the master exits
	origin          string        // web: scheme://host[:port]
	jar             http.CookieJar
	token           string
	dg              *digestChal
	nc              int
	shown           atomic.Pointer[dlInfo] // for lists while mu is held by a slow device
}

func waiting(state string) bool { return state == "pending" || state == "failed" || state == "dropped" }

type dlStore struct {
	mu sync.Mutex
	m  map[string]*devLogin
}

var devLogins = &dlStore{m: map[string]*devLogin{}}

// dlTestDial replaces the guarded dialer in tests (it refuses loopback).
var dlTestDial func(ctx context.Context, network, addr string) (net.Conn, error)

func (s *dlStore) get(id string) (*devLogin, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.m[id]
	if d == nil {
		return nil, fmt.Errorf("no login %q (op=list shows them)", id)
	}
	return d, nil
}

func (s *dlStore) list() []dlInfo {
	s.mu.Lock()
	ds := make([]*devLogin, 0, len(s.m))
	for _, d := range s.m {
		ds = append(ds, d)
	}
	s.mu.Unlock()
	out := make([]dlInfo, 0, len(ds))
	for _, d := range ds {
		if d.mu.TryLock() {
			i := d.dlInfo
			d.mu.Unlock()
			d.shown.Store(&i)
			out = append(out, i)
		} else if i := d.shown.Load(); i != nil { // busy with the device: the last known state
			out = append(out, *i)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// sweep ends what has run out of time and forgets old records.
func (s *dlStore) sweep() {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, d := range s.m {
		if !d.mu.TryLock() { // busy with the device: the next sweep will see it
			continue
		}
		switch {
		case (d.State == "pending" || d.State == "failed") && now.After(d.Created.Add(dlPendingTTL)):
			d.endLocked("expired", "не подтверждён вовремя")
		case (d.State == "active" || d.State == "dropped") && now.After(d.Expires):
			d.endLocked("expired", "срок сессии истёк")
		}
		old := !waiting(d.State) && d.State != "active" && now.Sub(d.Created) > dlKeep
		d.mu.Unlock()
		if old {
			delete(s.m, id)
		}
	}
}

func (s *dlStore) janitor(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			s.mu.Lock()
			for _, d := range s.m {
				d.mu.Lock()
				d.endLocked("closed", "шлюз остановлен")
				d.mu.Unlock()
			}
			s.mu.Unlock()
			return
		case <-t.C:
			s.sweep()
		}
	}
}

func closed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

func (d *devLogin) masterAlive() bool { return d.done != nil && !closed(d.done) }

// stopShell ends a shell that is a channel of the master.
func (d *devLogin) stopShell() {
	if d.shell != nil && d.shell.proc != nil {
		_ = d.shell.proc.Process.Kill()
		<-d.shell.done
	}
	d.shell = nil
}

func (d *devLogin) stopMaster() {
	d.stopShell()
	if d.master != nil && d.master.Process != nil {
		_ = d.master.Process.Kill()
		<-d.done
	}
	d.master, d.done = nil, nil
}

func (d *devLogin) wipe() {
	d.pass, d.elev, d.otp, d.token = "", "", "", ""
	d.jar, d.dg, d.nc = nil, nil, 0
}

// endLocked closes the session for good. d.mu must be held.
func (d *devLogin) endLocked(state, note string) {
	d.stopMaster()
	d.wipe()
	if d.dir != "" {
		_ = os.RemoveAll(d.dir)
		d.dir = ""
	}
	d.State = state
	if note != "" {
		d.Note = note
	}
}

// mask hides the session's secrets in text that goes back to Claude.
func (d *devLogin) mask(s string) string {
	for _, v := range d.secrets() {
		s = strings.ReplaceAll(s, v, "***")
	}
	return maskSecrets(s)
}

// secrets lists the session's secrets in the forms a device may echo them, longest first.
func (d *devLogin) secrets() []string {
	var out []string
	for _, v := range []string{d.pass, d.elev, d.otp, d.token} {
		if v == "" {
			continue
		}
		js, _ := json.Marshal(v)
		out = append(out, v, url.QueryEscape(v), html.EscapeString(v), string(js[1:len(js)-1]))
	}
	if d.pass != "" {
		out = append(out, base64.StdEncoding.EncodeToString([]byte(d.User+":"+d.pass)))
	}
	if u, err := url.Parse(d.Target); err == nil && d.jar != nil {
		for _, c := range d.jar.Cookies(u) {
			if len(c.Value) >= 8 {
				out = append(out, c.Value)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// maskCut masks text that was cut at a byte limit: a secret split by the cut leaves no prefix behind.
func (d *devLogin) maskCut(s string) string {
	for _, v := range d.secrets() {
		for n := min(len(v)-1, len(s)); n > 0; n-- {
			if strings.HasSuffix(s, v[:n]) {
				s = s[:len(s)-n]
				break
			}
		}
	}
	return d.mask(s)
}

// ---- request ----

type loginArgs struct {
	Op     string `json:"op"`
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Target string `json:"target"`
	User   string `json:"user"`
	Via    string `json:"via"` // pc-<id>: reach the device through that PC's agent
	Reason string `json:"reason"`
	// web
	Auth        string `json:"auth"`
	LoginURL    string `json:"login_url"`
	UserField   string `json:"user_field"`
	PassField   string `json:"pass_field"`
	TokenPath   string `json:"token_path"`
	HeaderName  string `json:"header_name"`
	InsecureTLS bool   `json:"insecure_tls"`
	// ssh
	Elevate string `json:"elevate"`
	OTP     bool   `json:"otp"`
	Shell   bool   `json:"shell"` // the device takes commands only in an interactive shell (= mode=shell)
	Minutes int    `json:"minutes"`
	connParams
	// status
	WaitSec int `json:"wait_sec"`
	// exec
	Command        string `json:"command"`
	Stdin          string `json:"stdin"`
	AsRoot         bool   `json:"as_root"`
	Mode           string `json:"mode"`
	BackupNote     string `json:"backup_note"`
	AllowDisruptiv bool   `json:"allow_disruptive"`
	TimeoutSec     int    `json:"timeout_sec"`
	Grep           string `json:"grep"`
	Head           int    `json:"head"`
	Tail           int    `json:"tail"`
	MaxBytes       int    `json:"max_bytes"`
	// http
	URL             string            `json:"url"`
	Method          string            `json:"method"`
	Headers         map[string]string `json:"headers"`
	Body            string            `json:"body"`
	FollowRedirects bool              `json:"follow_redirects"`
}

// params is the connection set given in the call. mode means the transport at request and set, read|write at exec.
func (x loginArgs) params() (dlParams, error) {
	p := dlParams{Mode: x.Mode, TimeoutSec: x.TimeoutSec, connParams: x.connParams}
	if x.Shell {
		if p.Mode != "" && p.Mode != "shell" {
			return p, errors.New("shell=true contradicts mode=" + p.Mode)
		}
		p.Mode = "shell"
	}
	return p, p.validate()
}

func (p dlParams) isZero() bool {
	b, _ := json.Marshal(p)
	return string(b) == "{}"
}

// dlInitParams: explicit arguments over a profile (given, or from login_targets). A target that was found to
// run no separate commands starts in a shell.
func (a *App) dlInitParams(d *devLogin, x dlParams) error {
	name := x.Profile
	if name == "" {
		if name = a.cfg.LoginTargets[d.Target]; name == "" {
			name = a.cfg.LoginTargets[d.addr]
		}
	}
	var p dlParams
	if name != "" {
		var err error
		if p, err = a.dlProfile(name); err != nil {
			return err
		}
	}
	d.p = p.merge(x)
	d.useShell = d.p.Mode == "shell"
	if d.useShell && d.Elevate != "" {
		return errors.New("shell mode does not go with elevate")
	}
	if (d.p.Mode == "" || d.p.Mode == "auto") && d.Elevate == "" {
		_, d.useShell = a.dlLearned()[d.learnKey()]
	}
	return nil
}

func dlOrigin(u *url.URL) string { return strings.ToLower(u.Scheme + "://" + u.Host) }

func (a *App) dlRequest(ctx context.Context, x loginArgs) (string, error) {
	devLogins.sweep()
	if len(strings.TrimSpace(x.Reason)) < minNoteLength {
		return "", errors.New("reason is required (at least 10 characters): the user sees it before signing in")
	}
	if x.Minutes <= 0 {
		x.Minutes = dlDefMinutes
	}
	x.Minutes = min(x.Minutes, dlMaxMinutes)
	if x.User != "" && !dlUserRe.MatchString(x.User) {
		return "", errors.New("user: letters, digits and ._@\\- only, up to 64")
	}
	for _, f := range []string{x.UserField, x.PassField} {
		if f != "" && !dlFieldRe.MatchString(f) {
			return "", errors.New("user_field/pass_field: letters, digits and _.[]:- only")
		}
	}
	if x.Mode == "read" || x.Mode == "write" { // the exec meaning of mode: nothing to do at request
		x.Mode = ""
	}
	params, err := x.params()
	if err != nil {
		return "", err
	}
	d := &devLogin{dlInfo: dlInfo{Kind: x.Kind, User: x.User, Reason: clip(strings.TrimSpace(x.Reason), 300),
		Minutes: x.Minutes, State: "pending", Created: time.Now()}}
	if x.Via != "" {
		id, err := a.dlVia(x.Via)
		if err != nil {
			return "", err
		}
		d.viaID, d.Via = id, fmt.Sprintf("pc-%05d", id)
	}
	switch x.Kind {
	case "ssh":
		if x.Auth != "" || x.LoginURL != "" || x.TokenPath != "" || x.HeaderName != "" {
			return "", errors.New("auth/login_url/token_path/header_name are for kind=web")
		}
		if x.User == "" {
			return "", errors.New("user is required for ssh")
		}
		if x.Elevate != "" && x.Elevate != "sudo" && x.Elevate != "su" {
			return "", errors.New(`elevate must be "sudo" or "su"`)
		}
		host, port := x.Target, 22
		if h, ok := a.cfg.Hosts[x.Target]; ok && d.viaID == 0 {
			host, port = h.Addr, h.Port
		} else if hh, pp, err := net.SplitHostPort(x.Target); err == nil {
			host = hh
			if port, err = strconv.Atoi(pp); err != nil || port < 1 || port > 65535 {
				return "", errors.New("bad port")
			}
		}
		if !validHost(host) || strings.HasPrefix(host, "-") {
			return "", errors.New("target: host alias, name or IP[:port]")
		}
		if d.viaID > 0 { // the PC resolves and checks the address on its own network
			if !dlViaHostRe.MatchString(host) {
				return "", errors.New("target with via: name or IP[:port] of a device on the PC's network")
			}
			d.Target, d.Elevate, d.OTP, d.addr, d.port = x.Target, x.Elevate, x.OTP, host, port
			if err := a.dlInitParams(d, params); err != nil {
				return "", err
			}
			break
		}
		ip := net.ParseIP(host)
		if ip == nil {
			c, cancel := context.WithTimeout(ctx, 5*time.Second)
			ips, err := net.DefaultResolver.LookupIP(c, "ip", host)
			cancel()
			if err != nil || len(ips) == 0 {
				return "", fmt.Errorf("cannot resolve %s", host)
			}
			ip = ips[0]
		}
		if err := a.checkDest("tcp", ip, port); err != nil {
			return "", err
		}
		d.Target, d.Elevate, d.OTP, d.addr, d.port = x.Target, x.Elevate, x.OTP, ip.String(), port
		if err := a.dlInitParams(d, params); err != nil {
			return "", err
		}
	case "web":
		if x.Elevate != "" || x.OTP || params.Mode != "" || x.connParams != (connParams{}) {
			return "", errors.New("elevate/otp/shell and the connection parameters are for kind=ssh")
		}
		u, err := url.Parse(x.Target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !validHost(u.Hostname()) || u.User != nil {
			return "", errors.New("target must be http(s)://host[:port]/ without credentials")
		}
		if d.viaID > 0 && !dlViaHostRe.MatchString(u.Hostname()) {
			return "", errors.New("target with via: http(s)://name-or-IP[:port]/ of a device on the PC's network")
		}
		if !dlAuths[x.Auth] {
			return "", errors.New("auth must be basic, digest, bearer, header, form or json")
		}
		lu := u
		if x.LoginURL != "" {
			if lu, err = u.Parse(x.LoginURL); err != nil || dlOrigin(lu) != dlOrigin(u) {
				return "", errors.New("login_url must be on the same origin as target")
			}
		}
		needUser := x.Auth != "bearer" && x.Auth != "header"
		if needUser && x.User == "" {
			return "", errors.New("user is required for auth=" + x.Auth)
		}
		if x.Auth == "header" && (x.HeaderName == "" || !dlFieldRe.MatchString(x.HeaderName)) {
			return "", errors.New("auth=header needs header_name, e.g. X-API-Key")
		}
		if x.TokenPath != "" && x.Auth != "json" {
			return "", errors.New("token_path is for auth=json")
		}
		if x.HeaderName != "" && !dlFieldRe.MatchString(x.HeaderName) {
			return "", errors.New("bad header_name")
		}
		d.Target, d.Auth, d.LoginURL, d.UserField, d.PassField = u.String(), x.Auth, lu.String(), x.UserField, x.PassField
		d.TokenPath, d.HeaderName, d.Insecure, d.origin = x.TokenPath, x.HeaderName, x.InsecureTLS, dlOrigin(u)
	default:
		return "", errors.New(`kind must be "ssh" or "web"`)
	}
	devLogins.mu.Lock()
	open := 0
	for _, o := range devLogins.m {
		if !o.mu.TryLock() { // busy means open
			open++
			continue
		}
		if waiting(o.State) || o.State == "active" {
			open++
		}
		o.mu.Unlock()
	}
	if open >= dlMaxOpen {
		devLogins.mu.Unlock()
		return "", errors.New("too many open logins: close some with op=close")
	}
	d.ID = "L" + strings.NewReplacer("-", "x", "_", "y").Replace(randToken(6))
	first := d.dlInfo
	d.shown.Store(&first)
	devLogins.m[d.ID] = d
	devLogins.mu.Unlock()
	return fmt.Sprintf("login %s requested (%s). Ask the user to open %s/ui/#logins and sign in there within 15 minutes; never ask for the password in chat. "+
		"Then: login op=status id=%s wait_sec=60.", d.ID, d.describe(), a.cfg.LoginURL, d.ID), nil
}

func (d *dlInfo) describe() string {
	via := ""
	if d.Via != "" {
		via = ", via " + d.Via
	}
	if d.Kind == "ssh" {
		s := "ssh " + d.User + "@" + d.Target
		if d.Elevate != "" {
			s += ", " + d.Elevate
		}
		return s + via
	}
	s := "web " + d.Target + ", " + d.Auth
	if d.User != "" {
		s += ", user " + d.User
	}
	return s + via
}

// dlViaHostRe: a device name or IP for a login through a PC. It ends up in ssh's ProxyCommand (run by a shell),
// so only characters that need no quoting.
var dlViaHostRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$`)

// dlVia checks "pc-<id>" (or the bare id) for a login through that PC's agent.
func (a *App) dlVia(via string) (int, error) {
	if a.desk == nil {
		return 0, errors.New("via: remote help (desk) is not enabled on this gateway")
	}
	id, err := strconv.Atoi(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(via)), "pc-"))
	if err != nil || id <= 0 {
		return 0, errors.New("via: pc-<id>, e.g. pc-12345")
	}
	return id, a.desk.relayReady(id)
}

func dlLine(i dlInfo) string {
	s := fmt.Sprintf("%s: %s — %s", i.ID, i.describe(), i.State)
	switch {
	case i.State == "active":
		s += " until " + i.Expires.Local().Format("15:04")
	case i.State == "pending":
		s += fmt.Sprintf(" (waits for the user until %s)", i.Created.Add(dlPendingTTL).Local().Format("15:04"))
	}
	if i.Note != "" {
		s += "; " + i.Note
	}
	return s
}

func (a *App) dlStatus(ctx context.Context, id string, wait int) (string, error) {
	devLogins.sweep()
	if id == "" {
		ls := devLogins.list()
		if len(ls) == 0 {
			return "no device logins", nil
		}
		var sb strings.Builder
		for _, l := range ls {
			sb.WriteString(dlLine(l) + "\n")
		}
		return strings.TrimRight(sb.String(), "\n"), nil
	}
	d, err := devLogins.get(id)
	if err != nil {
		return "", err
	}
	snap := func() dlInfo { d.mu.Lock(); defer d.mu.Unlock(); return d.dlInfo }
	first := snap()
	end := time.Now().Add(time.Duration(min(max(wait, 0), 60)) * time.Second)
	for cur := first; ; cur = snap() {
		if cur.State != first.State || cur.Tries != first.Tries || time.Now().After(end) {
			return d.statusText(cur), nil
		}
		select {
		case <-ctx.Done():
			return dlLine(cur), nil
		case <-time.After(time.Second):
		}
	}
}

func (d *devLogin) statusText(i dlInfo) string {
	s := dlLine(i)
	if i.Kind == "ssh" {
		d.mu.Lock()
		s += "\n" + d.describeParams()
		d.mu.Unlock()
	}
	return s
}

// ---- op=set ----

func (a *App) dlSet(x loginArgs) (string, error) {
	d, err := devLogins.get(x.ID)
	if err != nil {
		return "", err
	}
	if d.Kind != "ssh" {
		return "", errors.New("op=set is for ssh logins")
	}
	over, err := x.params()
	if err != nil {
		return "", err
	}
	if over.isZero() {
		return "", errors.New("op=set: nothing to change (mode, profile, prompt_regex, pager, timeout_sec, ...)")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !waiting(d.State) && d.State != "active" {
		return "", fmt.Errorf("login %s is %s: request a new one", d.ID, d.State)
	}
	next := d.p
	if over.Profile != "" { // a profile starts over, explicit arguments on top
		if next, err = a.dlProfile(over.Profile); err != nil {
			return "", err
		}
	}
	next = next.merge(over)
	shell := d.useShell
	switch next.Mode {
	case "shell":
		shell = true
	case "exec":
		shell = false
	}
	if shell && d.Elevate != "" {
		return "", errors.New("shell mode does not go with elevate")
	}
	old := d.p
	d.p = next
	if err := a.dlReshape(d, shell, old.needsReconnect(next)); err != nil {
		d.p = old
		return "", err
	}
	if over.Mode == "auto" {
		d.probed = false
	}
	if over.Mode == "exec" {
		a.dlLearn(d.learnKey(), false)
	}
	if d.shell != nil {
		d.shell.setOpts(d.p.shOpts())
	}
	return dlLine(d.dlInfo) + "\n" + d.describeParams(), nil
}

// dlReshape brings the connection to the wanted transport without asking for the password again. A shell is
// first tried as one more channel of the open connection; signing in again with the stored password is the
// fallback (and what a change of algorithms or terminal needs). d.mu must be held.
func (a *App) dlReshape(d *devLogin, shell, reconnect bool) error {
	was := d.useShell
	if d.State != "active" {
		d.useShell = shell
		return nil
	}
	if !reconnect {
		if shell == was {
			return nil
		}
		if shell && d.masterAlive() {
			if err := a.dlShellOnMaster(d); err == nil {
				d.useShell = true
				return nil
			}
		}
		if !shell && d.shell != nil && d.shell.proc != nil && d.masterAlive() {
			d.stopShell()
			d.useShell = false
			return nil
		}
	}
	if d.OTP || d.pass == "" {
		return errors.New("this change needs a new connection, which needs a one-time code: request a new login")
	}
	d.useShell = shell
	if err := a.dlSSHStart(d); err != nil {
		d.useShell = was // the next call signs in the old way
		return errors.New("signing in again failed: " + d.mask(err.Error()))
	}
	return nil
}

// ---- sign-in (from the page) ----

func (a *App) dlApprove(id, user, pass, elev, otp string) (string, error) {
	d, err := devLogins.get(id)
	if err != nil {
		return "", err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !waiting(d.State) {
		return "", errors.New("запрос уже не ждёт входа (" + d.State + ")")
	}
	if user != "" && user != d.User {
		if !dlUserRe.MatchString(user) {
			return "", errors.New("недопустимый логин")
		}
		d.User = user
	}
	if pass == "" {
		return "", errors.New("введите пароль")
	}
	if d.Kind == "ssh" && d.Elevate == "su" && elev == "" {
		return "", errors.New("нужен пароль root")
	}
	if d.OTP && otp == "" {
		return "", errors.New("нужен одноразовый код")
	}
	if d.Tries >= dlMaxTries {
		d.endLocked("failed", "слишком много попыток")
		return "", errors.New(d.Note)
	}
	d.Tries++
	d.pass, d.elev, d.otp = pass, elev, otp
	if d.Elevate == "sudo" && elev == "" {
		d.elev = pass
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if d.Kind == "ssh" {
		err = a.dlSSHStart(d)
	} else {
		err = a.dlWebLogin(ctx, d)
	}
	if err != nil {
		d.stopMaster()
		msg := d.mask(err.Error())
		d.wipe()
		d.State, d.Note = "failed", msg
		return "", errors.New(msg)
	}
	d.otp = "" // one-time
	d.State, d.Expires = "active", time.Now().Add(time.Duration(d.Minutes)*time.Minute)
	if d.Note == "" || d.Kind == "ssh" {
		d.Note = "вход выполнен"
	}
	return d.Note, nil
}

func (a *App) dlEnd(id, state string) (string, error) {
	d, err := devLogins.get(id)
	if err != nil {
		return "", err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if state == "denied" && !waiting(d.State) {
		return "", errors.New("запрос уже не ждёт входа")
	}
	if !waiting(d.State) && d.State != "active" {
		return "already " + d.State, nil
	}
	note := map[string]string{"denied": "отклонён пользователем", "closed": "сессия завершена"}[state]
	d.endLocked(state, note)
	return "login " + id + " " + state, nil
}

// ---- SSH ----

func (a *App) dlKnownHosts() string {
	return filepath.Join(filepath.Dir(a.cfg.StateFile), "devlogin_known_hosts")
}

func (a *App) dlSSHBase(d *devLogin) []string {
	check, known := "accept-new", a.dlKnownHosts()
	if _, ok := a.cfg.Hosts[d.Target]; ok && d.viaID == 0 { // an alias: its key is already pinned for ssh exec
		check, known = "yes", a.cfg.KnownHosts
	}
	args := []string{"-F", "/dev/null",
		"-o", "ControlPath=" + filepath.Join(d.dir, "c"),
		"-o", "StrictHostKeyChecking=" + check,
		"-o", "UserKnownHostsFile=" + known,
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
		"-o", "ConnectTimeout=" + strconv.Itoa(orInt(d.p.ConnectTimeoutSec, 10)),
		"-p", strconv.Itoa(d.port), "-l", d.User}
	args = append(args, d.p.algOpts()...)
	if d.viaID > 0 { // through the PC's agent; LAN addresses repeat across sites, so the host key is kept per PC
		exe, _ := os.Executable()
		target := net.JoinHostPort(d.addr, strconv.Itoa(d.port))
		args = append(args, "-o", "CheckHostIP=no",
			"-o", fmt.Sprintf("HostKeyAlias=pc-%05d/%s", d.viaID, target),
			"-o", fmt.Sprintf("ProxyCommand=%s desk-pipe %s %05d %s", filepath.ToSlash(exe), filepath.ToSlash(a.cfg.Desk.Socket), d.viaID, target))
	}
	return args
}

func dlOTPPrompt(p string) bool {
	p = strings.ToLower(p)
	for _, w := range []string{"code", "otp", "token", "verification", "one-time", "2fa", "authenticator", "код"} {
		if strings.Contains(p, w) {
			return true
		}
	}
	return false
}

// askpass answers ssh's password prompts over a socket in the session's private directory, so the
// password never appears in a command line or an environment variable.
type askpass struct {
	ln   net.Listener
	path string
}

func newAskpass(path string, answer func(prompt string) (string, bool)) (*askpass, error) {
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			line, _ := bufio.NewReader(io.LimitReader(c, 4096)).ReadString('\n')
			if ans, ok := answer(strings.TrimRight(line, "\r\n")); ok {
				_, _ = io.WriteString(c, "+"+ans)
			}
			_ = c.Close()
		}
	}()
	return &askpass{ln: ln, path: path}, nil
}

func (p *askpass) close() { _ = p.ln.Close(); _ = os.Remove(p.path) }

// runAskpass is the SSH_ASKPASS helper: ssh runs this binary with the prompt as its argument;
// it asks the gateway and prints the answer. A refusal (no answer) cancels the prompt.
func runAskpass(sock string, args []string) int {
	c, err := net.DialTimeout("unix", sock, 5*time.Second)
	if err != nil {
		return 1
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = fmt.Fprintf(c, "%s\n", strings.ReplaceAll(strings.Join(args, " "), "\n", " "))
	b, _ := io.ReadAll(io.LimitReader(c, 4096))
	if len(b) == 0 || b[0] != '+' {
		return 1
	}
	_, _ = os.Stdout.Write(append(b[1:], '\n'))
	return 0
}

// dlSSHStart opens the master connection: it signs in with the password (and the one-time code) and
// then carries every command of the session. d.mu must be held.
func (a *App) dlSSHStart(d *devLogin) error {
	d.stopMaster()
	if d.dir == "" {
		dir, err := os.MkdirTemp("", "mcpgw-login-")
		if err != nil {
			return err
		}
		d.dir = dir
	}
	sock := filepath.Join(d.dir, "c")
	_ = os.Remove(sock)
	pass, otp, n := d.pass, d.otp, 0
	ap, err := newAskpass(filepath.Join(d.dir, "a"), func(prompt string) (string, bool) {
		n++
		p := strings.ToLower(prompt)
		switch {
		case n > 4 || strings.Contains(p, "yes/no") || strings.Contains(p, "passphrase"):
			return "", false
		case dlOTPPrompt(p):
			return otp, otp != ""
		default:
			return pass, true
		}
	})
	if err != nil {
		return err
	}
	defer ap.close()
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	mode := []string{"-N", "-o", "ControlMaster=yes", "-o", "ControlPersist=no"}
	if d.useShell {
		mode = []string{d.ttyFlag(), "-o", "ControlMaster=no"}
	}
	args := append(append(a.dlSSHBase(d), mode...),
		"-o", "BatchMode=no", "-o", "PubkeyAuthentication=no",
		"-o", "PreferredAuthentications=keyboard-interactive,password", "-o", "NumberOfPasswordPrompts=1",
		"-o", "ServerAliveInterval="+strconv.Itoa(orInt(d.p.KeepaliveSec, 15)), "-o", "ServerAliveCountMax=3", d.addr)
	cmd := exec.Command(a.cfg.SSHBin, args...)
	cmd.Env = append(cleanEnv(), "SSH_ASKPASS="+exe, "SSH_ASKPASS_REQUIRE=force", "DISPLAY=:0", "MCPGW_ASKPASS="+ap.path)
	var se limitedBuf
	cmd.Stderr = &se
	limit := time.Duration(max(40, d.p.ConnectTimeoutSec+30)) * time.Second
	var sh *devShell
	var done chan struct{}
	if d.useShell {
		if sh, err = d.startShell(cmd, limit); sh != nil {
			done = sh.done
		}
	} else {
		done, err = dlStart(cmd, limit, func() bool { // ssh opens the control socket only after authentication
			_, serr := os.Stat(sock)
			return serr == nil
		})
	}
	switch {
	case errors.Is(err, errSSHExited):
		log.Printf("device login %s (%s) failed: %s", d.ID, d.describe(), d.mask(maskSecrets(clip(strings.TrimSpace(se.String()), 2000))))
		return dlSSHError(se.String())
	case errors.Is(err, errSSHSlow):
		return fmt.Errorf("устройство не ответило за %d секунд", int(limit.Seconds()))
	case err != nil:
		return err
	}
	d.master, d.done, d.shell = cmd, done, sh
	return nil
}

var (
	errSSHExited = errors.New("ssh exited")
	errSSHSlow   = errors.New("ssh not ready in time")
)

// dlStart starts ssh and waits until it is ready. done is closed when it exits.
func dlStart(cmd *exec.Cmd, limit time.Duration, ready func() bool) (chan struct{}, error) {
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	deadline := time.After(limit)
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return done, errSSHExited
		case <-deadline:
			_ = cmd.Process.Kill()
			<-done
			return done, errSSHSlow
		case <-tick.C:
			if ready() {
				return done, nil
			}
		}
	}
}

func (d *devLogin) ttyFlag() string {
	if d.p.PTY != nil && !*d.p.PTY {
		return "-T"
	}
	return "-tt"
}

// startShell runs cmd as an interactive shell and waits for its prompt. The shell is nil on error.
func (d *devLogin) startShell(cmd *exec.Cmd, limit time.Duration) (*devShell, error) {
	term := d.p.Term
	if term == "" {
		term = "vt100"
	}
	cmd.Env = append(cmd.Env, "TERM="+term)
	in, cleanup, err := shellStdin(cmd, d.ttyFlag() == "-tt", d.p.Cols, d.p.Rows)
	if err != nil {
		return nil, err
	}
	sh := &devShell{in: in, o: d.p.shOpts()}
	cmd.Stdout = sh
	_, _ = io.WriteString(in, sh.opts().newline)   // delivered once the shell is open: makes it print a prompt
	done, err := dlStart(cmd, limit, func() bool { // the device prints only after authentication
		out, silent := sh.peek()
		// wait for the prompt: the banner may pause before it (5s: a prompt we do not recognize)
		return len(out) > 0 && silent > 1500*time.Millisecond && (sh.atPrompt(out) || silent > 5*time.Second)
	})
	if err != nil {
		cleanup()
		return nil, err
	}
	sh.done = done
	go func() { <-done; cleanup() }()
	if out, _ := sh.peek(); sh.atPrompt(out) {
		sh.setPrompt(strings.TrimSpace(shAnsiRe.ReplaceAllString(lastLine(out), "")))
	}
	return sh, nil
}

// dlShellOnMaster opens the shell as one more channel of the open connection. d.mu must be held.
func (a *App) dlShellOnMaster(d *devLogin) error {
	d.stopShell()
	args := append(a.dlSSHBase(d), "-o", "ControlMaster=no", "-o", "BatchMode=yes", d.ttyFlag(), d.addr)
	cmd := exec.Command(a.cfg.SSHBin, args...)
	cmd.Env = cleanEnv()
	var se limitedBuf
	cmd.Stderr = &se
	sh, err := d.startShell(cmd, 15*time.Second)
	if err != nil {
		log.Printf("device login %s: no shell on the open connection: %v: %s", d.ID, err, d.mask(maskSecrets(clip(strings.TrimSpace(se.String()), 500))))
		return err
	}
	sh.proc = cmd
	d.shell = sh
	return nil
}

func dlSSHError(stderr string) error {
	s := strings.TrimSpace(stderr)
	switch {
	case strings.Contains(s, "IDENTIFICATION HAS CHANGED") || strings.Contains(s, "Host key verification failed"):
		return errors.New("ключ устройства не совпадает с запомненным (devlogin_known_hosts на шлюзе): устройство переустановлено или подменено")
	case strings.Contains(s, "Permission denied") || strings.Contains(s, "Authentication failed"):
		return errors.New("устройство не приняло логин или пароль (или вход по паролю на нём выключен)")
	case strings.Contains(s, "Connection refused"):
		return errors.New("SSH на устройстве не принимает подключения (порт закрыт)")
	case strings.Contains(s, "timed out") || strings.Contains(s, "No route") || strings.Contains(s, "unreachable"):
		return errors.New("устройство недоступно по сети")
	}
	// the last line alone is often only "Connection closed by UNKNOWN port 65535": keep the reason before it
	var keep []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "Warning: Permanently added") {
			keep = append(keep, l)
		}
	}
	s = strings.Join(keep[max(0, len(keep)-3):], "; ")
	if s == "" {
		s = "ssh завершился без сообщения"
	}
	return errors.New("ошибка входа: " + clip(s, 400))
}

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// dlSudo runs cmd under sudo; the password is the first line of stdin and never reaches the command.
func dlSudo(cmd string) string {
	return `IFS= read -r p; printf '%s\n' "$p" | sudo -S -p '' -v 2>/dev/null || { unset p; echo 'sudo: wrong password or not allowed' >&2; exit 1; }; unset p; sudo -n -- sh -c ` + shq(cmd)
}

// dlStripPty turns pty output into plain lines and drops su's password prompt.
func dlStripPty(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	if first, rest, ok := strings.Cut(s, "\n"); ok && strings.Contains(strings.ToLower(first), "assword") {
		return rest
	}
	return s
}

func (a *App) dlActive(d *devLogin) error {
	if d.State == "active" && time.Now().After(d.Expires) {
		d.endLocked("expired", "срок сессии истёк")
	}
	if d.State != "active" {
		return fmt.Errorf("login %s is %s: %s", d.ID, d.State, map[bool]string{true: "ask the user to sign in again at /ui/#logins", false: "request a new one"}[waiting(d.State)])
	}
	return nil
}

// dlEnsureSSH re-opens a dropped master with the stored password. d.mu must be held.
func (a *App) dlEnsureSSH(d *devLogin) error {
	if err := a.dlActive(d); err != nil {
		return err
	}
	// done is nil when signing in again for another mode failed and left no connection
	if d.masterAlive() {
		if !d.useShell || d.shell != nil && !closed(d.shell.done) {
			return nil
		}
		if d.OTP {
			return a.dlShellOnMaster(d)
		}
	}
	if d.OTP || d.pass == "" {
		d.stopMaster()
		d.wipe()
		d.State, d.Note = "dropped", "соединение потеряно; нужен новый вход с кодом"
		return fmt.Errorf("connection to %s dropped and the login needs a one-time code: ask the user to sign in again at /ui/#logins, then retry", d.Target)
	}
	if err := a.dlSSHStart(d); err != nil {
		d.wipe()
		d.State, d.Note = "dropped", "переподключение не удалось: "+d.mask(err.Error())
		return errors.New("connection dropped and signing in again failed: " + d.Note + "; ask the user to sign in at /ui/#logins")
	}
	return nil
}

// dlChangeRe: commands that change a device, at the start of a command. A speed bump, not a sandbox.
var dlChangeRe = regexp.MustCompile(`(?im)(^|[;&|(])\s*(sudo\s+(-\S+\s+)*)?(/\S*/)?(reboot|reload|poweroff|rm|rmdir|mv|dd|tee|truncate|kill|killall|pkill|useradd|userdel|usermod|service|undo)\b|[^0-9&>]>{1,2}\s*[^&\s]`)

func (a *App) dlExec(ctx context.Context, x loginArgs) (string, error) {
	d, err := devLogins.get(x.ID)
	if err != nil {
		return "", err
	}
	if d.Kind != "ssh" {
		return "", errors.New("op=exec is for ssh logins; use op=http")
	}
	if x.Mode == "" {
		x.Mode = "read"
	}
	if x.Mode != "read" && x.Mode != "write" {
		return "", errors.New(`mode must be "read" or "write"`)
	}
	if strings.TrimSpace(x.Command) == "" || len(x.Command) > 8192 || strings.ContainsRune(x.Command, 0) {
		return "", errors.New("command empty, too long or contains NUL")
	}
	if len(x.Stdin) > maxStdin {
		return "", errors.New("stdin too large")
	}
	ea := execArgs{Command: x.Command, Mode: x.Mode, Reason: x.Reason, BackupNote: x.BackupNote, AllowDisruptiv: x.AllowDisruptiv,
		Grep: x.Grep, Head: x.Head, Tail: x.Tail, MaxBytes: x.MaxBytes}
	if err := a.precheck(ea); err != nil {
		return "", err
	}
	remote, filters := x.Command, []lineFilter(nil)
	if x.Mode == "read" {
		if remote, filters, err = readPipeline(x.Command); err != nil {
			return "", err
		}
	}
	// no mcp-ro-shell on these devices: the gateway is the only guard of mode=read
	if x.Mode == "read" && (disruptive.MatchString(x.Command+"\n"+x.Stdin) || dlChangeRe.MatchString(x.Command+"\n"+x.Stdin)) {
		return "", errors.New("the command can change the device: use mode=write with reason and backup_note")
	}
	d.mu.Lock()
	if err := a.dlEnsureSSH(d); err != nil {
		d.mu.Unlock()
		return "", err
	}
	auto := d.p.Mode == "" || d.p.Mode == "auto"
	// a command that enters a configuration mode: on a channel of its own the mode would be lost at once
	if auto && !d.useShell && d.Elevate == "" && x.Mode == "write" && shEnterRe.MatchString(x.Command) {
		if err := a.dlReshape(d, true, false); err != nil {
			d.mu.Unlock()
			return "", err
		}
		a.dlLearn(d.learnKey(), true)
	}
	if x.TimeoutSec <= 0 {
		x.TimeoutSec = d.p.TimeoutSec
	}
	elevate, elev := d.Elevate, d.elev
	args := append(a.dlSSHBase(d), "-o", "ControlMaster=no", "-o", "BatchMode=yes")
	shell, done := d.shell, d.done
	useShell := d.useShell
	if useShell {
		done = shell.done
	}
	// elevate means a unix host; with a one-time code there is no signing in again, so nothing to find out
	probe := auto && !useShell && !d.probed && !d.OTP && d.Elevate == ""
	d.mu.Unlock()
	if probe {
		works, err := a.dlExecWorks(ctx, slices.Clip(args), d.addr, done)
		if err != nil {
			return "", err
		}
		if !works {
			if err := a.dlToShell(d); err != nil {
				return "", err
			}
			a.dlLearn(d.learnKey(), true)
		}
		d.mu.Lock()
		d.probed = true
		d.mu.Unlock()
		return a.dlExec(ctx, x)
	}
	if useShell {
		return a.dlShellExec(ctx, d, shell, done, x, ea, remote, filters)
	}
	stdin, tty := x.Stdin, false
	if x.AsRoot {
		switch elevate {
		case "sudo":
			remote, stdin = dlSudo(remote), elev+"\n"+x.Stdin
		case "su":
			if x.Stdin != "" {
				return "", errors.New("stdin is not supported with su")
			}
			remote, stdin, tty = "su - root -c "+shq(remote), elev+"\n", true
		default:
			return "", errors.New("this login was requested without elevate (sudo|su): request a new one")
		}
	}
	if tty {
		args = append(args, "-tt")
	}
	to := x.TimeoutSec
	if to <= 0 {
		to = defTimeout
	}
	to = min(to, maxTimeout)
	cctx, cancel := context.WithTimeout(ctx, time.Duration(to)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, a.cfg.SSHBin, append(args, d.addr, "--", remote)...)
	cmd.Env = cleanEnv()
	var so, se limitedBuf
	cmd.Stdout, cmd.Stderr = &so, &se
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	runErr := cmd.Run()
	code := 0
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			code = ee.ExitCode()
		} else {
			code = -1
		}
	}
	if cctx.Err() == context.DeadlineExceeded {
		se.Write([]byte("\n[timeout after " + strconv.Itoa(to) + "s]"))
	}
	out := so.String()
	if tty {
		out = dlStripPty(out)
	}
	if auto && strings.Contains(se.String(), "Session open refused by peer") {
		if err := a.dlToShell(d); err != nil {
			return "", err
		}
		return a.dlExec(ctx, x)
	}
	d.mu.Lock()
	out, serr := d.mask(out), strings.TrimSpace(d.mask(se.String()))
	d.mu.Unlock()
	raw, err := applyFilters(out, filters)
	if err != nil {
		return "", err
	}
	stdout, err := shapeOutput(raw, ea)
	if err != nil {
		return "", err
	}
	res := fmt.Sprintf("exit %d\n%s", code, stdout)
	if serr != "" {
		if len(serr) > 4096 {
			serr = strings.ToValidUTF8(serr[len(serr)-4096:], "")
		}
		res += "\n--- stderr ---\n" + serr
	}
	return res, nil
}

var dlProbeWait = 8 * time.Second

const dlProbeMark = "mcpgw-probe"

// dlExecWorks tries a harmless command on a channel of its own before the first real one, so that a command of
// the user is never run twice to find this out. done is the master's: a dead connection proves nothing.
func (a *App) dlExecWorks(ctx context.Context, args []string, addr string, done <-chan struct{}) (bool, error) {
	cctx, cancel := context.WithTimeout(ctx, dlProbeWait)
	defer cancel()
	cmd := exec.CommandContext(cctx, a.cfg.SSHBin, append(args, addr, "--", "echo "+dlProbeMark)...)
	cmd.Env = cleanEnv()
	cmd.WaitDelay = time.Second
	var so, se limitedBuf
	cmd.Stdout, cmd.Stderr = &so, &se
	runErr := cmd.Run()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	select {
	case <-done:
		return false, errors.New("the connection to the device dropped, retry")
	default:
	}
	code := 0
	var ee *exec.ExitError
	if errors.As(runErr, &ee) {
		code = ee.ExitCode()
	}
	return !dlExecRefused(so.String(), se.String(), code, cctx.Err() != nil), nil
}

// dlExecRefused reads the probe's result: a refused channel, only a prompt, or neither output nor exit status.
func dlExecRefused(stdout, stderr string, code int, timedOut bool) bool {
	if strings.Contains(stderr, "Session open refused by peer") {
		return true
	}
	out := strings.TrimSpace(shAnsiRe.ReplaceAllString(stdout, ""))
	switch {
	case strings.Contains(out, dlProbeMark):
		return false
	case out != "":
		return !strings.ContainsAny(out, "\r\n") && shPromptRe.MatchString(out)
	}
	return timedOut || (code == 255 && strings.TrimSpace(stderr) == "")
}

// dlToShell signs in again with the stored password, this time keeping one interactive shell.
func (a *App) dlToShell(d *devLogin) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.useShell {
		return nil
	}
	if d.OTP || d.pass == "" {
		return errors.New("the device runs no separate commands and signing in again needs a one-time code: not supported")
	}
	d.useShell = true
	if err := a.dlSSHStart(d); err != nil {
		return errors.New("the device runs commands only in a shell, and signing in again failed: " + d.mask(err.Error()))
	}
	return nil
}

// dlShellExec types the command into the login's shell, then the lines of stdin one by one (a batch: it stops at
// the first error, question or timeout). Every line is checked before anything is typed.
func (a *App) dlShellExec(ctx context.Context, d *devLogin, sh *devShell, done <-chan struct{}, x loginArgs, ea execArgs, line string, filters []lineFilter) (string, error) {
	if x.AsRoot {
		return "", errors.New("this device takes commands in its shell only: as_root is not supported")
	}
	type step struct {
		line    string
		filters []lineFilter
	}
	steps := []step{{line, filters}}
	if x.Stdin != "" {
		more := strings.Split(strings.TrimRight(strings.ReplaceAll(x.Stdin, "\r\n", "\n"), "\n"), "\n")
		if len(more) > dlMaxBatch {
			return "", fmt.Errorf("stdin: at most %d lines in a shell", dlMaxBatch)
		}
		for _, l := range more {
			st := step{line: l}
			if strings.TrimSpace(l) != "" {
				c := ea
				c.Command = l
				if err := a.precheck(c); err != nil {
					return "", err
				}
				if x.Mode == "read" {
					var err error
					if st.line, st.filters, err = readPipeline(l); err != nil {
						return "", err
					}
				}
			}
			steps = append(steps, st)
		}
	}
	at := sh.lastPrompt()
	for _, s := range steps {
		if strings.ContainsFunc(s.line, func(r rune) bool { return r < 32 && r != '\t' }) {
			return "", errors.New("one command line per call for this device (no newlines or control characters): more lines go into stdin")
		}
		if err := shCheck(s.line, x.Mode, x.AllowDisruptiv, at); err != nil {
			return "", err
		}
	}
	to := x.TimeoutSec
	if to <= 0 {
		to = defTimeout
	}
	all, cancelAll := context.WithTimeout(ctx, maxTimeout*time.Second)
	defer cancelAll()
	var prompt, note string
	var transcript strings.Builder
	failed, sent := false, 0
	for _, s := range steps {
		cctx, cancel := context.WithTimeout(all, time.Duration(min(to, maxTimeout))*time.Second)
		out, p, n, err := sh.run(cctx, s.line, done)
		cancel()
		if err != nil {
			return "", err
		}
		prompt, note = p, n
		sent++
		d.mu.Lock()
		out = d.mask(out)
		d.mu.Unlock()
		failed = shCliErrRe.MatchString(out)
		if out, err = applyFilters(out, s.filters); err != nil {
			return "", err
		}
		if len(steps) > 1 {
			fmt.Fprintf(&transcript, "%s %s\n", at, maskSecrets(s.line))
			if out != "" {
				transcript.WriteString(strings.TrimRight(out, "\n") + "\n")
			}
		} else {
			transcript.WriteString(out)
		}
		at = prompt
		if failed || note != "" {
			break
		}
	}
	stdout, err := shapeOutput(transcript.String(), ea)
	if err != nil {
		return "", err
	}
	res := "no exit code (shell)"
	switch {
	case prompt != "" && failed:
		res = "exit 1 (shell), prompt " + prompt
	case prompt != "":
		res = "exit 0 (shell), prompt " + prompt
	}
	if note != "" {
		res += "; " + note
	}
	if len(steps) > 1 {
		res += fmt.Sprintf("; %d of %d lines sent", sent, len(steps))
		if sent < len(steps) {
			res += " (stopped: the rest were NOT sent)"
		}
	}
	return res + "\n" + stdout, nil
}

// ---- web ----

type digestChal struct{ realm, nonce, opaque, qop, algo string }

var digestParam = regexp.MustCompile(`(\w+)\s*=\s*("([^"]*)"|[^,\s]*)`)

func parseDigest(h string) *digestChal {
	if len(h) < 7 || !strings.EqualFold(h[:7], "digest ") {
		return nil
	}
	c := &digestChal{}
	for _, m := range digestParam.FindAllStringSubmatch(h[7:], -1) {
		v := m[2]
		if strings.HasPrefix(v, `"`) {
			v = m[3]
		}
		switch strings.ToLower(m[1]) {
		case "realm":
			c.realm = v
		case "nonce":
			c.nonce = v
		case "opaque":
			c.opaque = v
		case "qop":
			c.qop = v
		case "algorithm":
			c.algo = v
		}
	}
	if c.nonce == "" {
		return nil
	}
	return c
}

// digestHeader answers the stored challenge (RFC 7616: MD5 or SHA-256, qop=auth or none).
func (d *devLogin) digestHeader(method, uri string) string {
	c := d.dg
	var h func() hash.Hash = md5.New
	if strings.EqualFold(c.algo, "SHA-256") {
		h = sha256.New
	}
	H := func(s string) string { x := h(); x.Write([]byte(s)); return hex.EncodeToString(x.Sum(nil)) }
	ha1, ha2 := H(d.User+":"+c.realm+":"+d.pass), H(method+":"+uri)
	d.nc++
	nc, cnonce := fmt.Sprintf("%08x", d.nc), randToken(8)
	auth := false
	for _, q := range strings.Split(c.qop, ",") {
		auth = auth || strings.TrimSpace(q) == "auth"
	}
	s := fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s"`, d.User, c.realm, c.nonce, uri)
	if auth {
		s += fmt.Sprintf(`, qop=auth, nc=%s, cnonce="%s", response="%s"`, nc, cnonce, H(ha1+":"+c.nonce+":"+nc+":"+cnonce+":auth:"+ha2))
	} else {
		s += fmt.Sprintf(`, response="%s"`, H(ha1+":"+c.nonce+":"+ha2))
	}
	if c.algo != "" {
		s += ", algorithm=" + c.algo
	}
	if c.opaque != "" {
		s += fmt.Sprintf(`, opaque="%s"`, c.opaque)
	}
	return s
}

func (a *App) dlClient(d *devLogin, to time.Duration, follow bool) *http.Client {
	dial := a.dialer(to).DialContext
	if d.viaID > 0 {
		id := d.viaID
		dial = func(ctx context.Context, _, addr string) (net.Conn, error) { return a.desk.openRelay(ctx, id, addr) }
	} else if dlTestDial != nil {
		dial = dlTestDial
	}
	tr := &http.Transport{DialContext: dial, Proxy: nil, DisableKeepAlives: true, TLSHandshakeTimeout: to, ResponseHeaderTimeout: to,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: d.Insecure, MinVersion: tls.VersionTLS12}} //nolint:gosec // opt-in for self-signed LAN devices
	hops := 0
	return &http.Client{Transport: tr, Timeout: to, Jar: d.jar, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		hops++
		if !follow || hops > 5 || dlOrigin(r.URL) != d.origin {
			return http.ErrUseLastResponse
		}
		return nil
	}}
}

// dlDo sends one request with the session's credentials; a digest challenge is answered once.
func (a *App) dlDo(ctx context.Context, cl *http.Client, d *devLogin, method, rawURL, body string, hdr map[string]string, max int) (*http.Response, []byte, error) {
	for try := 0; ; try++ {
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, rawURL, rd)
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("User-Agent", "mcpgw/"+version)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		switch d.Auth {
		case "basic":
			req.SetBasicAuth(d.User, d.pass)
		case "bearer":
			req.Header.Set("Authorization", "Bearer "+d.pass)
		case "header":
			req.Header.Set(d.HeaderName, d.pass)
		case "digest":
			if d.dg != nil {
				req.Header.Set("Authorization", d.digestHeader(method, req.URL.RequestURI()))
			}
		case "json":
			if d.token != "" {
				if d.HeaderName != "" {
					req.Header.Set(d.HeaderName, d.token)
				} else {
					req.Header.Set("Authorization", "Bearer "+d.token)
				}
			}
		}
		resp, err := cl.Do(req)
		if err != nil {
			return nil, nil, errors.New(d.mask(shortErr(err)))
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, int64(max)))
		resp.Body.Close()
		if d.Auth == "digest" && resp.StatusCode == http.StatusUnauthorized && try == 0 {
			if c := parseDigest(resp.Header.Get("WWW-Authenticate")); c != nil {
				d.dg, d.nc = c, 0
				continue
			}
		}
		return resp, data, nil
	}
}

var (
	reForm  = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	reInput = regexp.MustCompile(`(?is)<(?:input|button)\b([^>]*)>`)
	reAttr  = regexp.MustCompile(`(?is)([a-z_:-]+)\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))`)
)

func htmlAttrs(s string) map[string]string {
	m := map[string]string{}
	for _, a := range reAttr.FindAllStringSubmatch(s, -1) {
		v := a[3] + a[4] + a[5]
		m[strings.ToLower(a[1])] = html.UnescapeString(v)
	}
	return m
}

type loginForm struct {
	action, method, user, pass string
	fields                     url.Values // hidden fields and the named submit button
}

// findLoginForm picks the form with a password field (or the whole page when the inputs are outside a form).
func findLoginForm(page string) *loginForm {
	scopes := [][2]string{}
	for _, m := range reForm.FindAllStringSubmatch(page, -1) {
		scopes = append(scopes, [2]string{m[1], m[2]})
	}
	scopes = append(scopes, [2]string{"", page})
	for _, sc := range scopes {
		f := &loginForm{fields: url.Values{}}
		fa := htmlAttrs(sc[0])
		f.action, f.method = fa["action"], strings.ToUpper(fa["method"])
		submit := false
		for _, in := range reInput.FindAllStringSubmatch(sc[1], -1) {
			at := htmlAttrs(in[1])
			name, typ := at["name"], strings.ToLower(at["type"])
			if name == "" {
				continue
			}
			switch typ {
			case "password":
				if f.pass == "" {
					f.pass = name
				}
			case "hidden":
				f.fields.Set(name, at["value"])
			case "submit":
				if !submit {
					f.fields.Set(name, at["value"])
					submit = true
				}
			case "", "text", "email", "tel":
				if f.user == "" && f.pass == "" && strings.HasPrefix(strings.ToLower(in[0]), "<input") {
					f.user = name
				}
			}
		}
		if f.pass != "" {
			if f.method == "" {
				f.method = "POST"
			}
			return f
		}
	}
	return nil
}

// jsonPath reads a dotted path ("data.token", "items.0.id") from a JSON document.
func jsonPath(data []byte, p string) string {
	var v any
	if json.Unmarshal(data, &v) != nil {
		return ""
	}
	for _, k := range strings.Split(p, ".") {
		switch t := v.(type) {
		case map[string]any:
			v = t[k]
		case []any:
			i, err := strconv.Atoi(k)
			if err != nil || i < 0 || i >= len(t) {
				return ""
			}
			v = t[i]
		default:
			return ""
		}
	}
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	}
	return ""
}

// dlWebLogin signs in and checks the result. d.mu must be held.
func (a *App) dlWebLogin(ctx context.Context, d *devLogin) error {
	d.jar, _ = cookiejar.New(nil)
	d.dg, d.nc, d.token, d.Note = nil, 0, "", ""
	cl := a.dlClient(d, 20*time.Second, true)
	lu, _ := url.Parse(d.LoginURL)
	cookies := func() int { return len(d.jar.Cookies(lu)) }
	switch d.Auth {
	case "basic", "digest", "bearer", "header":
		resp, _, err := a.dlDo(ctx, cl, d, "GET", d.LoginURL, "", nil, dlMaxPage)
		if err != nil {
			return err
		}
		if resp.StatusCode == 401 || resp.StatusCode == 403 {
			return fmt.Errorf("устройство не приняло данные для входа (HTTP %d)", resp.StatusCode)
		}
		if d.Auth == "digest" && d.dg == nil {
			return fmt.Errorf("устройство не запросило digest-вход (HTTP %d): нужен другой способ", resp.StatusCode)
		}
		d.Note = fmt.Sprintf("проверка: GET %s → HTTP %d", lu.Path, resp.StatusCode)
	case "form":
		resp, page, err := a.dlDo(ctx, cl, d, "GET", d.LoginURL, "", nil, dlMaxPage)
		if err != nil {
			return err
		}
		f := findLoginForm(string(page))
		if f == nil {
			f = &loginForm{method: "POST", fields: url.Values{}}
		}
		uf, pf := d.UserField, d.PassField
		if uf == "" {
			uf = f.user
		}
		if pf == "" {
			pf = f.pass
		}
		if pf == "" {
			return errors.New("на странице входа нет поля пароля (вход через JavaScript?): нужен auth=json по API устройства или указать pass_field")
		}
		target, err := resp.Request.URL.Parse(f.action)
		if err != nil || dlOrigin(target) != d.origin {
			return errors.New("форма входа отправляет данные на другой адрес — отказ")
		}
		vals := f.fields
		if uf != "" {
			vals.Set(uf, d.User)
		}
		vals.Set(pf, d.pass)
		var r2 *http.Response
		var page2 []byte
		if f.method == "GET" {
			target.RawQuery = vals.Encode()
			r2, page2, err = a.dlDo(ctx, cl, d, "GET", target.String(), "", nil, dlMaxPage)
		} else {
			r2, page2, err = a.dlDo(ctx, cl, d, "POST", target.String(), vals.Encode(), map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, dlMaxPage)
		}
		if err != nil {
			return err
		}
		if r2.StatusCode >= 400 {
			return fmt.Errorf("устройство отклонило вход (HTTP %d)", r2.StatusCode)
		}
		if findLoginForm(string(page2)) != nil {
			return errors.New("после входа снова показана форма пароля: неверный пароль, капча или вход через JavaScript")
		}
		d.Note = fmt.Sprintf("вход по форме: HTTP %d, cookies %d", r2.StatusCode, cookies())
	case "json":
		uf, pf := d.UserField, d.PassField
		if uf == "" {
			uf = "username"
		}
		if pf == "" {
			pf = "password"
		}
		b, _ := json.Marshal(map[string]string{uf: d.User, pf: d.pass})
		resp, out, err := a.dlDo(ctx, cl, d, "POST", d.LoginURL, string(b), map[string]string{"Content-Type": "application/json", "Accept": "application/json"}, dlMaxPage)
		if err != nil {
			return err
		}
		if resp.StatusCode >= 400 {
			return fmt.Errorf("устройство отклонило вход (HTTP %d)", resp.StatusCode)
		}
		if d.TokenPath != "" {
			if d.token = jsonPath(out, d.TokenPath); d.token == "" {
				return fmt.Errorf("в ответе нет %s (HTTP %d)", d.TokenPath, resp.StatusCode)
			}
		}
		d.Note = fmt.Sprintf("вход по API: HTTP %d, cookies %d, токен %v", resp.StatusCode, cookies(), d.token != "")
	}
	return nil
}

func (a *App) dlHTTP(ctx context.Context, x loginArgs) (string, error) {
	d, err := devLogins.get(x.ID)
	if err != nil {
		return "", err
	}
	if d.Kind != "web" {
		return "", errors.New("op=http is for web logins; use op=exec")
	}
	base, _ := url.Parse(d.Target)
	u, err := base.Parse(x.URL)
	if err != nil || x.URL == "" {
		return "", errors.New("url: a path like /status or a full URL on " + d.origin)
	}
	if dlOrigin(u) != d.origin || u.User != nil {
		return "", errors.New("this login works only for " + d.origin)
	}
	m := strings.ToUpper(x.Method)
	if m == "" {
		m = "GET"
	}
	if !map[string]bool{"GET": true, "HEAD": true, "OPTIONS": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true}[m] {
		return "", errors.New("unsupported method")
	}
	write, err := needWrite(x.Mode, x.Reason, x.BackupNote)
	if err != nil {
		return "", err
	}
	if !write && m != "GET" && m != "HEAD" && m != "OPTIONS" {
		return "", errors.New(m + " can change state: repeat with mode=write, reason and backup_note")
	}
	if len(x.Body) > 1<<20 {
		return "", errors.New("body too large")
	}
	for k, v := range x.Headers {
		lk := strings.ToLower(k)
		if lk == "host" || lk == "authorization" || lk == "cookie" || strings.ContainsAny(k+v, "\r\n") || (d.HeaderName != "" && strings.EqualFold(k, d.HeaderName)) {
			return "", errors.New("invalid header (credentials are added by the gateway)")
		}
	}
	max := x.MaxBytes
	if max <= 0 {
		max = netDefBody
	}
	max = min(max, netMaxBody)
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := a.dlActive(d); err != nil {
		return "", err
	}
	start := time.Now()
	resp, data, err := a.dlDo(ctx, a.dlClient(d, clampTimeout(x.TimeoutSec), x.FollowRedirects), d, m, u.String(), x.Body, x.Headers, max+1)
	if err != nil {
		return "", err
	}
	trunc := len(data) > max
	if trunc {
		data = data[:max]
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s %s (login %s)\nstatus: %s (%d ms)\n", m, u.Redacted(), d.ID, resp.Status, time.Since(start).Milliseconds())
	var hk []string
	for k := range resp.Header {
		hk = append(hk, k)
	}
	sort.Strings(hk)
	for _, k := range hk {
		if strings.EqualFold(k, "Set-Cookie") {
			fmt.Fprintf(&sb, "%s: [%d cookie(s) kept by the gateway]\n", k, len(resp.Header[k]))
			continue
		}
		fmt.Fprintf(&sb, "%s: %s\n", k, clip(d.mask(strings.Join(resp.Header[k], ", ")), 300))
	}
	text := d.mask(string(data))
	if trunc {
		text = d.maskCut(string(data))
	}
	sb.WriteString("\n" + render([]byte(text))) // mask first: render may turn the body into hex
	if trunc {
		fmt.Fprintf(&sb, "\n[body truncated at %d bytes]", max)
	}
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		sb.WriteString("\n[the device refused: its session may have ended; close this login and request a new one]")
	}
	return d.mask(sb.String()), nil
}

// ---- tool and page ----

func loginTool() tool {
	str := func(s string) map[string]any { return prop("string", s) }
	return tool{Name: "login", Destructive: true,
		Description: "Sign in to a device that needs a password, without seeing it. op=request(kind=ssh|web, target, user, reason[, minutes, via]) — " +
			"via=pc-<id>: a device on that PC's network, reached through its mcp016desk agent (target: LAN name or IP; private addresses only). " +
			"ssh: target alias|host[:port], elevate=sudo|su, otp=true if it asks for a code. Connection, all optional, at request or set: " +
			"mode=auto|shell|exec (auto, the default: exec, and a shell when the device runs no separate commands or gets \"configure terminal\"; a shell keeps configuration modes between calls, so choose it for switch/router CLIs), " +
			"profile=qtech-rgos|qtech-fastpath|qtech-qsr|linux, pty (true), term (vt100), cols/rows, prompt_regex, pager=auto|none|space, pager_regex, confirm_regex, newline=cr|crlf|lf, " +
			"kex/host_key_algs/ciphers/macs (\"+name\" adds to the defaults), connect_timeout_sec (10), idle_timeout_sec (off), keepalive_sec (15), timeout_sec (exec, default 60). " +
			"set(id, any of these) changes an open session without asking for the password again. " +
			"In a shell, stdin lines are typed one by one after command (max 200; stops at an error or question) and commands that change the device need mode=write; " +
			"a result marked waiting_for_input is a question: answer it with the next exec. web: target URL, auth=basic|digest|bearer|header|form|json, " +
			"login_url, user_field/pass_field, token_path (json), header_name (header, or the token header for json), insecure_tls. " +
			"Then tell the user to open the /ui link given and sign in; NEVER ask for passwords in chat. status(id[,wait_sec<=60]) (shows the parameters in effect) / list; " +
			"exec(id, command[, as_root, stdin, mode=write+reason+backup_note, grep/head/tail]) over the open SSH session; " +
			"http(id, url (path or URL on the same origin), method, headers, body; non-GET needs mode=write) with the session's cookies/credentials; close(id).",
		Schema: obj(map[string]any{
			"op": opProp("request", "status", "list", "set", "exec", "http", "close"), "id": str("login id"),
			"kind": opProp("ssh", "web"), "target": str("ssh: alias|host[:port]; web: http(s)://host[:port]/"), "user": str("login name (the user can change it)"), "via": str("pc-<id>: reach target through that PC's agent (devices on its LAN)"),
			"reason": str("request: shown to the user; exec/http write: why"), "minutes": prop("integer", "session length, default 30, max 480"),
			"auth": opProp("basic", "digest", "bearer", "header", "form", "json"), "login_url": str("web: login page/endpoint, default target"),
			"user_field": str("form/json: user field name"), "pass_field": str("form/json: password field name"), "token_path": str("json: token in the answer, e.g. data.token"),
			"header_name": str("header: name for the key; json: header for the token (default Authorization: Bearer)"), "insecure_tls": prop("boolean", "web: self-signed certificate"),
			"elevate": opProp("sudo", "su"), "otp": prop("boolean", "ssh: the device asks for a one-time code"), "shell": prop("boolean", "ssh: same as mode=shell"), "wait_sec": prop("integer", "status: wait for a change, max 60"),
			"command": str("exec: command"), "stdin": str("exec: stdin"), "as_root": prop("boolean", "exec: through sudo/su of the login"),
			"mode": opProp("read", "write", "auto", "shell", "exec"), "backup_note": str("write: backup/rollback"), "allow_disruptive": prop("boolean", "write: confirm a disruptive command"),
			"timeout_sec": prop("integer", "exec 1-600, http 1-60"),
			"profile":     str("ssh: device profile"), "pty": prop("boolean", "shell: ask for a terminal"), "term": str("shell: TERM"), "cols": prop("integer", "shell: terminal width"), "rows": prop("integer", "shell: terminal height"),
			"prompt_regex": str("shell: matches the prompt line"), "pager": opProp("auto", "none", "space"), "pager_regex": str("shell: pager line"), "confirm_regex": str("shell: question line"), "newline": opProp("cr", "crlf", "lf"),
			"kex": str("ssh algorithms"), "host_key_algs": str("ssh algorithms"), "ciphers": str("ssh algorithms"), "macs": str("ssh algorithms"),
			"connect_timeout_sec": prop("integer", "ssh"), "idle_timeout_sec": prop("integer", "shell: silence that ends a command"), "keepalive_sec": prop("integer", "ssh"), "grep": str("exec: keep matching lines"), "head": prop("integer", "exec: first N lines"),
			"tail": prop("integer", "exec: last N lines"), "max_bytes": prop("integer", "returned bytes"),
			"url": str("http: path or URL"), "method": str("http: GET default"), "headers": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
			"body": str("http: body"), "follow_redirects": prop("boolean", "http: same-origin redirects")}, "op"),
		Run: func(ctx context.Context, a *App, raw json.RawMessage) (string, map[string]any, error) {
			var x loginArgs
			if err := decode(raw, &x); err != nil {
				return "", nil, err
			}
			lf := map[string]any{"op": x.Op, "id": x.ID}
			var s string
			var err error
			switch x.Op {
			case "request":
				lf["kind"], lf["target"], lf["user"], lf["auth"], lf["reason"] = x.Kind, clip(x.Target, 200), x.User, x.Auth, x.Reason
				s, err = a.dlRequest(ctx, x)
			case "status", "list":
				if x.Op == "list" {
					x.ID = ""
				}
				s, err = a.dlStatus(ctx, x.ID, x.WaitSec)
			case "set":
				if p, perr := x.params(); perr == nil {
					lf["set"] = p
				}
				lf["reason"] = x.Reason
				s, err = a.dlSet(x)
			case "exec":
				if x.Stdin != "" {
					lf["stdin"] = maskSecrets(clip(x.Stdin, 400))
				}
				lf["command"], lf["mode"], lf["as_root"], lf["reason"], lf["backup_note"] = maskSecrets(clip(x.Command, 400)), x.Mode, x.AsRoot, x.Reason, x.BackupNote
				s, err = a.dlExec(ctx, x)
			case "http":
				lf["url"], lf["method"], lf["mode"], lf["reason"] = clip(x.URL, 200), x.Method, x.Mode, x.Reason
				s, err = a.dlHTTP(ctx, x)
			case "close":
				s, err = a.dlEnd(x.ID, "closed")
			default:
				err = errors.New("op must be request, status, list, set, exec, http or close")
			}
			return s, lf, err
		}}
}

// uiLogins: GET lists the requests; POST {op: approve|deny|close, id, user, pass, elev, otp}.
func (a *App) uiLogins(w http.ResponseWriter, r *http.Request) {
	devLogins.sweep()
	if r.Method != http.MethodPost {
		writeJSON(w, 200, map[string]any{"logins": devLogins.list(), "pending_minutes": int(dlPendingTTL.Minutes())})
		return
	}
	var x struct {
		Op, ID, User, Pass, Elev, OTP string
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&x); err != nil {
		jerr(w, 400, "bad request")
		return
	}
	var msg string
	var err error
	switch x.Op {
	case "approve":
		msg, err = a.dlApprove(x.ID, strings.TrimSpace(x.User), x.Pass, x.Elev, strings.TrimSpace(x.OTP))
	case "deny":
		msg, err = a.dlEnd(x.ID, "denied")
	case "close":
		msg, err = a.dlEnd(x.ID, "closed")
	default:
		jerr(w, 400, "unknown op")
		return
	}
	a.uiLog(r, "login_"+x.Op, map[string]any{"id": x.ID, "ok": err == nil})
	if err != nil {
		jerr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"message": msg})
}
