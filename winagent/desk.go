package main

// mcpdesk: the same agent, reached through an outgoing link to the gateway instead of a listening port.
// The agent dials the gateway (WebSocket over TLS, system proxy honoured), proves its identity with its
// SSH host key and waits. When the gateway needs a session it asks for one; the agent opens a second
// WebSocket and serves SSH over it with the usual mcpwin checks. Nothing on this PC listens on the network.

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

type deskLink int

const (
	linkConnecting deskLink = iota
	linkOnline
	linkOffline
	linkReplaced  // another copy (or the service) took over this identity
	linkForgotten // the operator removed this PC
	linkStopped
)

type logLine struct {
	T    time.Time
	Kind string // "read" "write" "deny" "info" "warn" "msg"
	Text string
}

type DeskState struct {
	ID       int
	Link     deskLink
	LinkErr  string // friendly reason when offline
	Since    time.Time
	NextTry  time.Time
	Fails    int
	Sessions int
	Viewing  int // live screen sessions
	LastOp   time.Time
	Elevated bool
	Paused   bool
	Proxy    string
	Service  bool // running as the Windows service
	Diag     *DiagReport
	DiagBusy bool
	Awake    string
	Restore  string // restore point note of this run
	Handover bool   // an elevated/updated copy is starting and will take over
}

type Desk struct {
	conf    *DeskConf
	srv     *Server
	service bool
	dataDir string
	exe     string
	key     ssh.Signer

	mu       sync.Mutex
	st       DeskState
	logs     []logLine
	streams  map[net.Conn]struct{}
	notify   chan struct{}
	poke     chan struct{} // reconnect now
	ctrlOut  chan any
	lastAct  atomic.Int64
	chatNew  atomic.Bool   // an operator message the window has not shown yet
	modSHA   string        // the screen module that the gateway named or this build carries (under modMu)
	sessWant atomic.Uint32 // the Windows session the operator picked with rd op=session (0: automatic)
}

func newDesk(conf *DeskConf, service bool, dataDir, exe string) (*Desk, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	key, err := loadHostKey(dataDir)
	if err != nil {
		return nil, fmt.Errorf("identity key: %w", err)
	}
	cfg := &Config{DataDir: dataDir, ROKeys: conf.ROKeys, RWKeys: conf.RWKeys, MaxSessions: 6}
	if err := cfg.finish(false); err != nil {
		return nil, err
	}
	srv, err := newServer(cfg)
	if err != nil {
		return nil, err
	}
	d := &Desk{conf: conf, srv: srv, service: service, dataDir: dataDir, exe: exe, key: key,
		streams: map[net.Conn]struct{}{}, notify: make(chan struct{}, 1), poke: make(chan struct{}, 1)}
	srv.desk = d
	if service {
		srv.protected = append(srv.protected, filepath.Dir(exe))
	} else {
		up := os.Getenv("USERPROFILE")
		for _, sub := range []string{"", "Desktop", "Documents", "Downloads", "Pictures", "Music", "Videos", "OneDrive"} {
			if up != "" {
				srv.protected = append(srv.protected, filepath.Join(up, sub))
			}
		}
	}
	srv.audit.hook = d.auditHook
	d.st.ID, _ = strconv.Atoi(readSmall(filepath.Join(dataDir, "id.txt")))
	d.st.Elevated = isElevated()
	d.st.Service = service
	go d.extractEmbedded()
	d.st.Link = linkConnecting
	return d, nil
}

// ---- state for the console ----

func (d *Desk) changed() {
	select {
	case d.notify <- struct{}{}:
	default:
	}
}

func (d *Desk) snapshot() (DeskState, []logLine) {
	d.mu.Lock()
	defer d.mu.Unlock()
	l := make([]logLine, len(d.logs))
	copy(l, d.logs)
	return d.st, l
}

func (d *Desk) update(f func(*DeskState)) {
	d.mu.Lock()
	f(&d.st)
	d.mu.Unlock()
	d.changed()
	d.sendState()
}

func (d *Desk) addLog(kind, text string) {
	d.mu.Lock()
	d.logs = append(d.logs, logLine{T: time.Now(), Kind: kind, Text: text})
	if len(d.logs) > 200 {
		d.logs = d.logs[len(d.logs)-200:]
	}
	d.mu.Unlock()
	d.changed()
}

func (d *Desk) touch() { d.lastAct.Store(time.Now().Unix()) }

func (d *Desk) idleFor() time.Duration {
	t := d.lastAct.Load()
	if t == 0 {
		return time.Duration(1 << 62)
	}
	return time.Since(time.Unix(t, 0))
}

func (d *Desk) auditHook(m map[string]any) {
	if m["ev"] != "exec" {
		return
	}
	d.touch()
	cmd, _ := m["cmd"].(string)
	cmd = strings.Join(strings.Fields(cmd), " ")
	kind := "read"
	if m["role"] == "rw" {
		kind = "write"
	}
	if why, ok := m["denied"].(string); ok {
		d.addLog("deny", clip(cmd, 120)+" — отклонено: "+clip(why, 120))
		return
	}
	d.mu.Lock()
	d.st.LastOp = time.Now()
	d.mu.Unlock()
	d.addLog(kind, clip(cmd, 160))
}

func (d *Desk) connDelta(n int) {
	wasIdle := d.idleFor() > 10*time.Minute
	d.touch()
	d.mu.Lock()
	d.st.Sessions += n
	d.mu.Unlock()
	if n > 0 && wasIdle { // every command is a short session: announce only the start of a stretch of work
		d.addLog("info", "оператор начал работу")
	}
	d.changed()
	d.sendState()
}

// ---- control link ----

type ctrlMsg struct {
	T       string `json:"t"`
	Nonce   string `json:"nonce,omitempty"`
	ID      int    `json:"id,omitempty"`
	Tok     string `json:"tok,omitempty"`
	Msg     string `json:"msg,omitempty"`
	Note    string `json:"note,omitempty"`
	Dial    string `json:"dial,omitempty"`    // open: host:port of a device on this PC's network to relay to
	Kind    string `json:"kind,omitempty"`    // open: "" (SSH), "module" (the gateway checks or pushes the view module), "view" (live screen)
	Sha     string `json:"sha,omitempty"`     // module: SHA-256 of the gateway's build
	Size    int    `json:"size,omitempty"`    // module: its size
	Ask     bool   `json:"ask,omitempty"`     // view: ask the user first
	Session uint32 `json:"session,omitempty"` // view: the Windows session to show (0: the agent chooses)
	Text    string `json:"text,omitempty"`    // chat
	Seq     int64  `json:"seq,omitempty"`
}

type helloMsg struct {
	T        string  `json:"t"`
	Key      string  `json:"key"`
	Sig      string  `json:"sig"`
	WantID   int     `json:"want_id"`
	Host     string  `json:"host"`
	User     string  `json:"user"`
	OS       string  `json:"os"`
	Ver      string  `json:"ver"`
	Mode     string  `json:"mode"`
	Elevated bool    `json:"elevated"`
	Paused   bool    `json:"paused"`
	Sessions int     `json:"sessions"`
	Takeover bool    `json:"takeover"`
	HW       *deskHW `json:"hw,omitempty"`
}

type stateMsg struct {
	T        string `json:"t"`
	Elevated bool   `json:"elevated"`
	Paused   bool   `json:"paused"`
	Sessions int    `json:"sessions"`
	User     string `json:"user,omitempty"`
	Viewing  int    `json:"viewing"`
}

func (d *Desk) sendState() {
	d.mu.Lock()
	m := stateMsg{T: "state", Elevated: d.st.Elevated, Paused: d.st.Paused, Sessions: d.st.Sessions, User: consoleUser(d.service), Viewing: d.st.Viewing}
	ch := d.ctrlOut
	d.mu.Unlock()
	if ch != nil {
		select {
		case ch <- m:
		default:
		}
	}
}

var (
	errReplaced  = errors.New("replaced")
	errForgotten = errors.New("forgotten")
)

// run keeps the link up until ctx ends.
func (d *Desk) run(ctx context.Context, takeover bool) {
	go d.srv.pruneLoop(ctx)
	backoff := 2 * time.Second
	for ctx.Err() == nil {
		d.update(func(s *DeskState) { s.Link = linkConnecting; s.NextTry = time.Time{} })
		started := time.Now()
		err := d.connectOnce(ctx, takeover)
		takeover = false
		if ctx.Err() != nil {
			break
		}
		if errors.Is(err, errReplaced) || errors.Is(err, errForgotten) {
			l := linkReplaced
			if errors.Is(err, errForgotten) {
				l = linkForgotten
			}
			d.mu.Lock()
			handover := d.st.Handover
			d.mu.Unlock()
			if handover && l == linkReplaced {
				d.addLog("info", "работу продолжает новая копия программы")
				d.update(func(s *DeskState) { s.Link = linkStopped })
				return
			}
			d.update(func(s *DeskState) { s.Link = l; s.LinkErr = "" })
			select { // wait for the user to press "reconnect"
			case <-ctx.Done():
				return
			case <-d.poke:
				takeover = true
				continue
			}
		}
		if time.Since(started) > time.Minute {
			backoff = 2 * time.Second
		}
		next := time.Now().Add(backoff)
		d.update(func(s *DeskState) {
			s.Link = linkOffline
			s.LinkErr = friendlyLinkErr(err)
			s.NextTry = next
			s.Fails++
		})
		d.mu.Lock()
		fails, diag, busy := d.st.Fails, d.st.Diag, d.st.DiagBusy
		d.mu.Unlock()
		if fails >= 2 && !busy && (diag == nil || time.Since(diag.At) > 3*time.Minute) {
			go d.runDiag(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-d.poke:
			resetProxyCache()
		case <-time.After(backoff):
		}
		if backoff < time.Minute {
			backoff *= 2
		}
	}
}

func friendlyLinkErr(err error) string {
	if err == nil {
		return "соединение прервано"
	}
	s := err.Error()
	switch {
	case errors.Is(err, errTLSClock):
		return "неправильные дата или время на компьютере"
	case errors.Is(err, errTLSIntercept):
		return "защищённое соединение подменяется (антивирус или прокси с проверкой HTTPS)"
	case strings.Contains(s, "proxy") && strings.Contains(s, "407"):
		return "прокси-сервер требует пароль"
	case strings.HasPrefix(s, "proxy "):
		return "прокси-сервер не пропускает соединение"
	case strings.Contains(s, "no such host"):
		return "не удаётся найти адрес сервера (DNS)"
	case strings.Contains(s, "i/o timeout") || strings.Contains(s, "deadline exceeded"):
		return "сервер не отвечает"
	case strings.Contains(s, "refused"):
		return "сервер отклонил соединение"
	case strings.Contains(s, "network is unreachable") || strings.Contains(s, "unreachable"):
		return "нет связи с сетью"
	case strings.Contains(s, "server answered"):
		// the status only: the body may be a redirect page with the server's address (hidden version)
		s, _, _ = strings.Cut(strings.TrimPrefix(s, "server answered "), ": ")
		return "сервер не принял подключение: " + clip(s, 80)
	case strings.HasPrefix(s, "gateway: "):
		return strings.TrimPrefix(s, "gateway: ")
	}
	return "нет соединения с сервером"
}

func (d *Desk) connectOnce(ctx context.Context, takeover bool) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	d.update(func(s *DeskState) { s.Proxy = systemProxy(d.conf.URL).String() })
	ws, err := d.conf.dialGateway(ctx, "/agent/link", nil)
	if err != nil {
		return err
	}
	defer ws.Close()
	go func() { <-ctx.Done(); ws.Close() }()
	dec := json.NewDecoder(ws)
	enc := json.NewEncoder(ws)
	_ = ws.SetReadDeadline(time.Now().Add(20 * time.Second))
	var ch ctrlMsg
	if err := dec.Decode(&ch); err != nil {
		return err
	}
	if ch.T == "error" {
		return errors.New("gateway: " + ch.Msg)
	}
	if ch.T != "challenge" || ch.Nonce == "" {
		return errors.New("gateway: неожиданный ответ сервера")
	}
	sig, err := d.key.Sign(rand.Reader, []byte("mcpdesk-link\x00"+ch.Nonce))
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	d.mu.Lock()
	want := d.st.ID
	paused, sessions := d.st.Paused, d.st.Sessions
	d.mu.Unlock()
	if want == 0 {
		want = candidateID()
	}
	mode := "attended"
	if d.service {
		mode = "service"
	}
	hello := helloMsg{T: "hello", Key: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(d.key.PublicKey()))),
		Sig: base64.StdEncoding.EncodeToString(ssh.Marshal(sig)), WantID: want, Host: host, User: consoleUser(d.service),
		OS: osVersion(), Ver: version, Mode: mode, Elevated: isElevated(), Paused: paused, Sessions: sessions, Takeover: takeover, HW: hardware()}
	if err := enc.Encode(hello); err != nil {
		return err
	}
	var wel ctrlMsg
	if err := dec.Decode(&wel); err != nil {
		return err
	}
	switch wel.T {
	case "welcome":
	case "error":
		return errors.New("gateway: " + wel.Msg)
	case "bye":
		if wel.Msg == "forgotten" {
			return errForgotten
		}
		return errReplaced
	default:
		return errors.New("gateway: неожиданный ответ сервера")
	}
	if wel.ID != d.st.ID {
		_ = os.WriteFile(filepath.Join(d.dataDir, "id.txt"), []byte(strconv.Itoa(wel.ID)), 0o600)
	}
	out := make(chan any, 16)
	d.mu.Lock()
	d.ctrlOut = out
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		d.ctrlOut = nil
		d.mu.Unlock()
	}()
	d.update(func(s *DeskState) {
		s.ID, s.Link, s.LinkErr, s.Since, s.Fails = wel.ID, linkOnline, "", time.Now(), 0
	})
	d.addLog("info", "подключено к серверу помощи"+d.conf.wrap(" ", ""))
	if d.service {
		d.writeServiceStatus()
	}
	werr := make(chan error, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case m := <-out:
				_ = ws.SetWriteDeadline(time.Now().Add(20 * time.Second))
				if err := enc.Encode(m); err != nil {
					werr <- err
					return
				}
			}
		}
	}()
	rerr := make(chan error, 1)
	msgs := make(chan ctrlMsg)
	go func() {
		for {
			_ = ws.SetReadDeadline(time.Now().Add(100 * time.Second)) // the gateway pings every 30 s
			var m ctrlMsg
			if err := dec.Decode(&m); err != nil {
				rerr <- err
				return
			}
			select {
			case msgs <- m:
			case <-ctx.Done():
				return
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-werr:
			return err
		case err := <-rerr:
			return err
		case m := <-msgs:
			switch m.T {
			case "ping":
				select {
				case out <- ctrlMsg{T: "pong"}:
				default:
				}
			case "open":
				switch {
				case m.Kind == "module":
					go d.openModule(ctx, m.Tok, m.Sha, m.Size)
				case m.Kind == "view":
					go d.openView(ctx, m.Tok, m.Ask, m.Session)
				case m.Kind != "":
					// a newer gateway asks for something this agent does not know
				case m.Dial != "":
					go d.openRelay(ctx, m.Tok, m.Dial)
				default:
					go d.openStream(ctx, m.Tok)
				}
			case "bye":
				if m.Msg == "forgotten" {
					d.addLog("warn", "оператор удалил этот компьютер из списка")
					return errForgotten
				}
				d.addLog("warn", "подключение перешло к другой копии программы")
				return errReplaced
			case "note":
				d.addLog("msg", m.Note)
			case "chat":
				d.chatFromOperator(m.Text)
			}
		}
	}
}

// addStreams registers connections that a pause must close. false: the access is paused already.
func (d *Desk) addStreams(cs ...net.Conn) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.st.Paused {
		return false
	}
	for _, c := range cs {
		d.streams[c] = struct{}{}
	}
	return true
}

func (d *Desk) openStream(ctx context.Context, tok string) {
	d.mu.Lock()
	paused := d.st.Paused
	d.mu.Unlock()
	if paused || tok == "" || len(tok) > 128 {
		return
	}
	ws, err := d.conf.dialGateway(ctx, "/agent/stream", map[string]string{"X-Desk-Token": tok})
	if err != nil {
		d.addLog("warn", "не удалось открыть сеанс: "+friendlyLinkErr(err))
		return
	}
	if !d.addStreams(ws) {
		ws.Close()
		return
	}
	defer func() {
		d.mu.Lock()
		delete(d.streams, ws)
		d.mu.Unlock()
	}()
	d.srv.handleConn(ctx, ws, "gateway")
}

// relaySeen: when each relay target was last announced in the window.
var relaySeen sync.Map

// relayAllowed: a device login through this PC may reach only its local networks, never the internet or the PC itself.
func relayAllowed(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	_, cgnat, _ := net.ParseCIDR("100.64.0.0/10")
	return ip.IsPrivate() || ip.IsLinkLocalUnicast() || cgnat.Contains(ip)
}

// relayDial resolves target on this PC's network and connects to the first allowed address.
func relayDial(ctx context.Context, target string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, errors.New("неверный адрес")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, errors.New("имя не найдено в сети этого компьютера")
	}
	for _, ip := range ips {
		if relayAllowed(ip) {
			c, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
			if err != nil {
				return nil, errors.New("устройство не отвечает: " + ip.String() + ":" + port)
			}
			return c, nil
		}
	}
	return nil, errors.New("разрешены только адреса локальной сети: " + ips[0].String())
}

// openRelay connects the gateway to a device on this PC's network (a login by password that the operator
// asked for): the answer line "OK" or "ERR <reason>" first, then the device's TCP stream.
func (d *Desk) openRelay(ctx context.Context, tok, target string) {
	d.mu.Lock()
	paused := d.st.Paused
	d.mu.Unlock()
	if tok == "" || len(tok) > 128 || len(target) > 300 {
		return
	}
	var dev net.Conn
	var derr error
	if paused {
		derr = errors.New("доступ приостановлен пользователем")
	} else {
		dev, derr = relayDial(ctx, target)
	}
	ws, err := d.conf.dialGateway(ctx, "/agent/stream", map[string]string{"X-Desk-Token": tok})
	if err != nil {
		if dev != nil {
			dev.Close()
		}
		d.addLog("warn", "не удалось открыть сеанс: "+friendlyLinkErr(err))
		return
	}
	defer ws.Close()
	if derr != nil {
		_, _ = ws.Write([]byte("ERR " + derr.Error() + "\n"))
		d.addLog("warn", "вход на устройство "+target+" не удался: "+derr.Error())
		return
	}
	defer dev.Close()
	if !d.addStreams(ws, dev) { // paused while the device was being dialed
		_, _ = ws.Write([]byte("ERR доступ приостановлен пользователем\n"))
		return
	}
	defer func() {
		d.mu.Lock()
		delete(d.streams, ws)
		delete(d.streams, dev)
		d.mu.Unlock()
	}()
	if _, err := ws.Write([]byte("OK\n")); err != nil {
		return
	}
	if t, ok := relaySeen.Load(target); !ok || time.Since(t.(time.Time)) > 10*time.Minute { // web logins open a connection per request
		d.addLog("info", "оператор вошёл на устройство в вашей сети: "+target)
	}
	relaySeen.Store(target, time.Now())
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(dev, ws); done <- struct{}{} }()
	go func() { _, _ = io.Copy(ws, dev); done <- struct{}{} }()
	<-done
}

func (d *Desk) setPaused(p bool) {
	d.mu.Lock()
	d.st.Paused = p
	var cl []net.Conn
	if p {
		for c := range d.streams {
			cl = append(cl, c)
		}
	}
	d.mu.Unlock()
	for _, c := range cl {
		c.Close()
	}
	if p {
		d.addLog("warn", "доступ приостановлен")
	} else {
		d.addLog("info", "доступ возобновлён")
	}
	d.changed()
	d.sendState()
}

func (d *Desk) reconnect() {
	select {
	case d.poke <- struct{}{}:
	default:
	}
}

// lastRestorePointPS prints "last restore point: <time> (<hours> h ago) <description>" or "last restore point: none"
// and leaves the age in hours in $age (-1 when there is none).
const lastRestorePointPS = `$age = -1
$last = Get-ComputerRestorePoint -ErrorAction SilentlyContinue -ErrorVariable rpErr | Sort-Object SequenceNumber | Select-Object -Last 1
if ($rpErr) { 'last restore point: unknown (' + $rpErr[0] + ')' } elseif ($last) {
  $t = [Management.ManagementDateTimeConverter]::ToDateTime($last.CreationTime)
  $age = ((Get-Date) - $t).TotalHours
  'last restore point: {0:yyyy-MM-dd HH:mm} ({1:N1} h ago) {2}' -f $t, $age, $last.Description
} else { 'last restore point: none' }
`

// createRestorePoint runs only on an explicit "mcpwin restorepoint". Creating a point takes minutes,
// so when the last one is younger than 24 h (Windows' own limit) it only reports that one.
func (d *Desk) createRestorePoint(ctx context.Context, desc string) string {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	var out, errb strings.Builder
	script := `$ErrorActionPreference='Stop'
` + lastRestorePointPS + `if ($age -ge 0 -and $age -lt 24) { 'skipped: the last point is fresh enough'; return }
try { Enable-ComputerRestore -Drive "$env:SystemDrive\" -ErrorAction SilentlyContinue } catch {}
$before = @(Get-ComputerRestorePoint -ErrorAction SilentlyContinue).Count
Checkpoint-Computer -Description '` + strings.ReplaceAll(clip(desc, 200), "'", "''") + `' -RestorePointType MODIFY_SETTINGS -WarningVariable w 3>$null
$after = @(Get-ComputerRestorePoint -ErrorAction SilentlyContinue).Count
if ($after -gt $before) { 'created' } elseif ($w) { 'skipped: ' + ($w -join ' ') } else { 'skipped' }`
	d.addLog("info", "проверяем точку восстановления системы…")
	code, err := d.srv.runPS(ctx, script, false, &out, &errb)
	res := strings.TrimSpace(out.String())
	var note string
	switch {
	case err != nil:
		note = "restore point not created: " + err.Error()
	case code != 0:
		note = "restore point not created: " + clip(strings.TrimSpace(errb.String()), 200)
	case strings.HasSuffix(res, "created"):
		d.addLog("info", "точка восстановления создана")
		note = "restore point created: " + clip(desc, 200)
	default:
		note = clip(res, 400)
	}
	d.update(func(s *DeskState) { s.Restore = note })
	return note
}
