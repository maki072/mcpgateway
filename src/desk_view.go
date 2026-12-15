package main

// Live screen control (the operator's viewer in the web UI and in the operator app). The browser opens a WebSocket
// to /ui/api/view; the gateway makes sure the PC has the view module (mcp016view.exe, pushed over a stream when
// the agent lacks this build), asks the agent for a "view" stream and splices the two. The bytes are the view
// protocol (length-prefixed messages) end to end; the gateway only adds an error message when it cannot connect.

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

// viewMinVer is the first mcpwin that runs the view module and the chat.
const viewMinVer = "0.3.0"

// view protocol message types the gateway itself sends (see winagent/view/proto.go).
const viewMsgInfo = 0x06

// viewFrame encodes one protocol message: 4-byte little-endian length of type+payload, type, payload.
func viewFrame(typ byte, payload []byte) []byte {
	b := binary.LittleEndian.AppendUint32(nil, uint32(1+len(payload)))
	b = append(b, typ)
	return append(b, payload...)
}

// module returns the view module (cached until the file changes).
func (h *deskHub) module() ([]byte, string, time.Time, error) {
	if h.cfg.ViewBinary == "" {
		return nil, "", time.Time{}, errors.New("screen control is not configured on this gateway (desk.view_binary)")
	}
	h.modMu.Lock()
	defer h.modMu.Unlock()
	st, err := os.Stat(h.cfg.ViewBinary)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	if h.mod != nil && st.ModTime().Equal(h.modTime) {
		return h.mod, h.modSum, h.modTime, nil
	}
	b, err := os.ReadFile(h.cfg.ViewBinary)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	if len(b) < 2 || string(b[:2]) != "MZ" {
		return nil, "", time.Time{}, errors.New("view module is not a Windows program")
	}
	s := sha256.Sum256(b)
	h.mod, h.modSum, h.modTime = b, hex.EncodeToString(s[:]), st.ModTime()
	return h.mod, h.modSum, h.modTime, nil
}

// viewReady says whether pc-<id> can be controlled live.
func (h *deskHub) viewReady(id int) error {
	if h.cfg.ViewBinary == "" {
		return errors.New("управление экраном на шлюзе не настроено (desk.view_binary)")
	}
	ag, lv, known := h.agent(id)
	switch {
	case !known:
		return fmt.Errorf("pc-%05d не зарегистрирован", id)
	case lv == nil:
		return fmt.Errorf("pc-%05d не в сети", id)
	case verLess(ag.Ver, viewMinVer):
		return fmt.Errorf("на pc-%05d агент %s, для управления экраном нужен %s или новее (обновить: rd op=update)", id, ag.Ver, viewMinVer)
	}
	return nil
}

// readLine reads one short answer line from an agent stream.
func readLine(br *bufio.Reader, c net.Conn, d time.Duration) (string, error) {
	_ = c.SetReadDeadline(time.Now().Add(d))
	defer c.SetReadDeadline(time.Time{})
	var sb strings.Builder
	for sb.Len() < 512 {
		b, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		if b == '\n' {
			return strings.TrimSpace(sb.String()), nil
		}
		sb.WriteByte(b)
	}
	return "", errors.New("answer too long")
}

// ensureModule makes the agent hold this gateway's view module: it answers HAVE, or NEED and then receives it.
func (h *deskHub) ensureModule(id int) error {
	mod, sum, _, err := h.module()
	if err != nil {
		return err
	}
	s, err := h.openStreamMsg(id, func(tok string) any {
		return map[string]any{"t": "open", "tok": tok, "kind": "module", "sha": sum, "size": len(mod)}
	}, 20*time.Second)
	if err != nil {
		return err
	}
	defer s.Close()
	br := bufio.NewReader(s)
	line, err := readLine(br, s, 20*time.Second)
	if err != nil {
		return fmt.Errorf("pc-%05d не ответил о модуле: %v", id, err)
	}
	switch {
	case line == "HAVE":
		return nil
	case line == "NEED":
	case strings.HasPrefix(line, "ERR "):
		return fmt.Errorf("pc-%05d: %s", id, clip(line[4:], 200))
	default:
		return fmt.Errorf("pc-%05d: неожиданный ответ о модуле", id)
	}
	start := time.Now()
	_ = s.SetWriteDeadline(time.Now().Add(3 * time.Minute))
	if _, err := s.Write(mod); err != nil {
		return fmt.Errorf("передача модуля на pc-%05d прервалась: %v", id, err)
	}
	_ = s.SetWriteDeadline(time.Time{})
	line, err = readLine(br, s, time.Minute)
	if err != nil || line != "OK" {
		return fmt.Errorf("pc-%05d не принял модуль: %s", id, clip(strings.TrimPrefix(line, "ERR "), 200))
	}
	h.a.audit.log(map[string]any{"ev": "desk_module_push", "id": id, "bytes": len(mod), "ms": time.Since(start).Milliseconds()})
	return nil
}

// openView returns a stream to the PC's view module after the agent's "OK" (the user may have been asked first).
// session is the Windows session the operator picked (0: the agent chooses).
func (h *deskHub) openView(id int, session uint32) (net.Conn, error) {
	if err := h.viewReady(id); err != nil {
		return nil, err
	}
	if err := h.ensureModule(id); err != nil {
		return nil, err
	}
	h.mu.Lock()
	ask := false
	if ag := h.agents[id]; ag != nil {
		ask = ag.AskView // the user is asked only when the operator ticked it for this PC
	}
	h.mu.Unlock()
	s, err := h.openStreamMsg(id, func(tok string) any {
		return map[string]any{"t": "open", "tok": tok, "kind": "view", "ask": ask, "session": session}
	}, 30*time.Second)
	if err != nil {
		return nil, err
	}
	br := bufio.NewReader(s)
	line, err := readLine(br, s, 75*time.Second) // the user has up to a minute to answer
	if err != nil {
		s.Close()
		return nil, fmt.Errorf("pc-%05d не открыл экран: %v", id, err)
	}
	if line != "OK" {
		s.Close()
		return nil, fmt.Errorf("pc-%05d: %s", id, clip(strings.TrimPrefix(line, "ERR "), 200))
	}
	return &bufConn{Conn: s, r: br}, nil
}

// countConn counts bytes for the audit log.
type countConn struct {
	net.Conn
	in, out atomic.Int64
}

func (c *countConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.in.Add(int64(n))
	return n, err
}

func (c *countConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.out.Add(int64(n))
	return n, err
}

const viewIdle = 90 * time.Second // a viewer silent for this long is gone

// idleConn gives every read and write of a long-lived connection its own deadline.
type idleConn struct {
	net.Conn
	r io.Reader // the buffered reader left from the HTTP server
}

func (c *idleConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(viewIdle))
	return c.r.Read(p)
}

func (c *idleConn) Write(p []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(viewIdle))
	return c.Conn.Write(p)
}

// uiView is the operator's WebSocket for one PC: /ui/api/view?id=<id>.
func (a *App) uiView(w http.ResponseWriter, r *http.Request) {
	h := a.desk
	if h == nil {
		jerr(w, 404, "remote help is not configured")
		return
	}
	if !sameOrigin(a, r) { // WebSockets carry the cookie from any page: only our own page may open one
		jerr(w, 403, "bad origin")
		return
	}
	id, err := parseDeskID(r.URL.Query().Get("id"))
	if err != nil {
		jerr(w, 400, err.Error())
		return
	}
	session, _ := strconv.ParseUint(r.URL.Query().Get("session"), 10, 32)
	ss := a.uiSessionFrom(r)
	if ss == nil {
		jerr(w, 401, "not logged in")
		return
	}
	ws, err := wsUpgrade(w, r)
	if err != nil {
		return
	}
	defer ws.Close()
	ic := &idleConn{Conn: ws.Conn, r: ws.br}
	ws.Conn, ws.br = ic, bufio.NewReader(ic)
	fail := func(msg string) {
		js, _ := json.Marshal(map[string]string{"error": msg})
		_ = ws.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, _ = ws.Write(viewFrame(viewMsgInfo, js))
	}
	js, _ := json.Marshal(map[string]string{"status": "подключаемся к pc-" + fmt.Sprintf("%05d", id) + "…"})
	_, _ = ws.Write(viewFrame(viewMsgInfo, js))
	start := time.Now()
	s, err := h.openView(id, uint32(session))
	ip := clientIP(r).String()
	if err != nil {
		a.audit.log(map[string]any{"ev": "desk_view_fail", "id": id, "ip": ip, "err": err.Error()})
		fail(err.Error())
		return
	}
	cs := &countConn{Conn: s}
	defer cs.Close()
	h.mu.Lock()
	if ag := h.agents[id]; ag != nil && !ag.Used {
		ag.Used, h.dirty = true, true
	}
	h.mu.Unlock()
	a.audit.log(map[string]any{"ev": "desk_view_start", "id": id, "ip": ip, "wait_ms": time.Since(start).Milliseconds()})
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(cs, ws); done <- struct{}{} }()
	go func() { _, _ = io.Copy(ws, cs); done <- struct{}{} }()
	ping := time.NewTicker(viewIdle / 3)
	defer ping.Stop()
	for open := true; open; {
		select {
		case <-done:
			open = false
		case <-ss.done: // signed out, or the passphrase was changed
			open = false
		case <-ping.C: // browsers answer pings by themselves, also in a background tab
			open = ws.Ping() == nil
		}
	}
	a.audit.log(map[string]any{"ev": "desk_view_end", "id": id, "ip": ip, "secs": int(time.Since(start).Seconds()),
		"bytes_in": cs.out.Load(), "bytes_out": cs.in.Load()})
}

// uiOpApp serves the operator app with this gateway's address appended ("MCPOPAP1").
func (a *App) uiOpApp(w http.ResponseWriter, r *http.Request) {
	if a.desk == nil || a.cfg.Desk.OpBinary == "" {
		jerr(w, 404, "приложение оператора на шлюзе не настроено (desk.op_binary)")
		return
	}
	b, err := os.ReadFile(a.cfg.Desk.OpBinary)
	if err != nil || len(b) < 2 || string(b[:2]) != "MZ" {
		log.Printf("op app: %v", err)
		jerr(w, 503, "unavailable")
		return
	}
	trailer, _ := json.Marshal(map[string]any{"url": opAppURL(a.cfg.PublicURL, r.Host)})
	b = append(b, trailer...)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(trailer)))
	b = append(b, "MCPOPAP1"...)
	w.Header().Set("Content-Type", "application/vnd.microsoft.portable-executable")
	w.Header().Set("Content-Disposition", `attachment; filename="mcp016op.exe"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	_, _ = w.Write(b)
}

// uiViewPage is the viewer (one PC per window). It loads without a session and asks for one like the main page.
// connect-src also allows the operator app's local bridge (ws://127.0.0.1) for direct connections.
func (a *App) uiViewPage(w http.ResponseWriter, r *http.Request) {
	nonce := randToken(16)
	hd := w.Header()
	hd.Set("Content-Type", "text/html; charset=utf-8")
	hd.Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; img-src 'self' blob: data:; "+
		"connect-src 'self' ws://127.0.0.1:*; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	_, _ = io.WriteString(w, strings.ReplaceAll(viewHTML, "{{NONCE}}", nonce))
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9.-]+(:[0-9]{1,5})?$`)

// opAppURL is the address built into the operator app: the one the operator downloaded it from (they reached
// the gateway there, e.g. on a non-standard port), or public_url.
func opAppURL(public, host string) string {
	if hostRe.MatchString(host) {
		return "https://" + host + "/ui/"
	}
	return strings.TrimRight(public, "/") + "/ui/"
}
