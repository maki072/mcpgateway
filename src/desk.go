package main

// Remote help for Windows PCs (mcpdesk): agents dial in over WebSocket, get a 5-digit id and become
// ssh hosts "pc-<id>". ssh reaches them through "mcpgw desk-pipe" (ProxyCommand) and a unix socket:
// the gateway asks the agent over its control link to open a stream, and splices the two.

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type DeskCfg struct {
	Binary       string   `json:"binary"`         // mcpwin-windows-amd64.exe; served with the gateway configuration appended
	ROKey        string   `json:"ro_key"`         // gateway private keys for the agents (public halves: <path>.pub)
	RWKey        string   `json:"rw_key"`         //
	Name         string   `json:"name"`           // shown to users, default: host of public_url
	AgentURL     string   `json:"agent_url"`      // what agents dial, default public_url
	AgentCIDRs   []string `json:"agent_cidrs"`    // who may download and connect agents, default everyone
	Registry     string   `json:"registry"`       // default: <dir of state_file>/desk.json
	KnownHosts   string   `json:"known_hosts"`    // default: <dir of state_file>/desk_known_hosts
	Socket       string   `json:"socket"`         // default: <dir of state_file>/desk.sock
	MaxAgents    int      `json:"max_agents"`     // registered ids, default 2000
	MaxOnline    int      `json:"max_online"`     // default 300
	NoAutoUpdate bool     `json:"no_auto_update"` // do not update agents automatically
	ForgetDays   int      `json:"forget_days"`    // ids never used by the operator are dropped after this many days offline, default 30
	TLSPin       []string `json:"tls_pin"`        // optional SPKI SHA-256 pins handed to agents
	ViewBinary   string   `json:"view_binary"`    // mcp016view.exe: the screen-control module, pushed to agents on demand; empty = no live control
	OpBinary     string   `json:"op_binary"`      // mcp016op.exe: the operator app, served from the web UI
}

func (c *Config) deskDefaults() error {
	d := c.Desk
	if d == nil {
		return nil
	}
	if d.Binary == "" || d.ROKey == "" || d.RWKey == "" {
		return errors.New("config: desk needs binary, ro_key and rw_key")
	}
	base := filepath.Dir(c.StateFile)
	if d.Registry == "" {
		d.Registry = filepath.Join(base, "desk.json")
	}
	if d.KnownHosts == "" {
		d.KnownHosts = filepath.Join(base, "desk_known_hosts")
	}
	if d.Socket == "" {
		d.Socket = filepath.Join(base, "desk.sock")
	}
	if d.AgentURL == "" {
		d.AgentURL = c.PublicURL
	}
	if d.Name == "" {
		if u, err := url.Parse(d.AgentURL); err == nil {
			d.Name = u.Hostname()
		}
	}
	if len(d.AgentCIDRs) == 0 {
		d.AgentCIDRs = []string{"0.0.0.0/0", "::/0"}
	}
	if d.MaxAgents <= 0 {
		d.MaxAgents = 2000
	}
	if d.MaxOnline <= 0 {
		d.MaxOnline = 300
	}
	if d.ForgetDays <= 0 {
		d.ForgetDays = 30
	}
	for _, p := range []string{d.Socket, d.KnownHosts} {
		if strings.ContainsAny(p, " \"'") {
			return fmt.Errorf("config: desk path %q must not contain spaces or quotes", p)
		}
	}
	return nil
}

type deskAgent struct {
	ID       int       `json:"id"`
	Key      string    `json:"key"` // ssh-ed25519 AAAA...
	Host     string    `json:"host"`
	User     string    `json:"user"`
	OS       string    `json:"os"`
	Ver      string    `json:"ver"`
	Mode     string    `json:"mode"`
	IP       string    `json:"ip"`
	Name     string    `json:"name,omitempty"`    // given by the operator in the web UI
	Project  string    `json:"project,omitempty"` // kb project (projects/<project>): log node and @group of the PC
	Note     string    `json:"note,omitempty"`
	First    time.Time `json:"first"`
	LastSeen time.Time `json:"last_seen"`
	Used     bool      `json:"used,omitempty"` // the operator opened a session at least once
	Elevated bool      `json:"elevated"`
	HW       *deskHW   `json:"hw,omitempty"`
	Fav      bool      `json:"fav,omitempty"`       // operator's favourite
	AskView  bool      `json:"ask_view,omitempty"`  // ask the user before screen control even when the service runs
	NoUpdate bool      `json:"no_update,omitempty"` // the operator switched automatic agent updates off
	ChatRead int64     `json:"chat_read,omitempty"` // the operator has read the chat up to this message
}

type deskLive struct {
	id       int
	conn     *wsConn
	out      chan any
	since    time.Time
	ip       string
	mu       sync.Mutex
	paused   bool
	sessions int
	elevated bool
	user     string
	viewing  int // live screen sessions
	done     chan struct{}
}

// shotGeom maps the last picture to the screen: screen = Left + x/Scale (Left/Top may be fractional after a region crop).
type shotGeom struct {
	Left, Top float64
	Scale     float64
	W, H      int // picture size
	Display   int
	At        time.Time
}

type deskHub struct {
	a        *App
	cfg      *DeskCfg
	nets     []*net.IPNet
	roPub    string
	rwPub    string
	mu       sync.Mutex
	agents   map[int]*deskAgent
	byKey    map[string]int
	live     map[int]*deskLive
	pending  map[string]chan net.Conn
	regTimes map[string][]time.Time // ip -> new registrations
	dlTimes  map[string][]time.Time
	shots    map[int]shotGeom
	chats    map[int][]chatMsg
	chatT    map[string][]time.Time
	dirty    bool
	verSum   string // client exe the version was read from
	verExe   string
	updTried map[int]string // version already pushed (or tried) per PC
	updSlot  chan struct{}
	binMu    sync.Mutex
	binCache [4][]byte // [quiet + 2*full]
	binMod   [4]time.Time
	binModV  [4]time.Time // module time of a full build
	binSum   [4]string
	modMu    sync.Mutex
	mod      []byte // the view module, cached
	modSum   string
	modTime  time.Time
}

func readPub(path string) (string, error) {
	b, err := os.ReadFile(path + ".pub")
	if err != nil {
		return "", err
	}
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return "", fmt.Errorf("%s.pub: not an authorized_keys line", path)
	}
	return f[0] + " " + f[1], nil
}

func newDeskHub(a *App) (*deskHub, error) {
	cfg := a.cfg.Desk
	h := &deskHub{a: a, cfg: cfg, updSlot: make(chan struct{}, 2), agents: map[int]*deskAgent{}, byKey: map[string]int{}, live: map[int]*deskLive{},
		pending: map[string]chan net.Conn{}, regTimes: map[string][]time.Time{}, dlTimes: map[string][]time.Time{}, shots: map[int]shotGeom{}, chats: map[int][]chatMsg{}, chatT: map[string][]time.Time{}}
	var err error
	if h.nets, err = parseCIDRs(cfg.AgentCIDRs); err != nil {
		return nil, err
	}
	if h.roPub, err = readPub(cfg.ROKey); err != nil {
		return nil, err
	}
	if h.rwPub, err = readPub(cfg.RWKey); err != nil {
		return nil, err
	}
	if b, err := os.ReadFile(cfg.Registry); err == nil {
		var list []*deskAgent
		if err := json.Unmarshal(b, &list); err != nil {
			return nil, fmt.Errorf("desk registry: %w", err)
		}
		for _, ag := range list {
			h.agents[ag.ID] = ag
			h.byKey[ag.Key] = ag.ID
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if _, err := os.Stat(cfg.Binary); err != nil {
		return nil, fmt.Errorf("desk binary: %w", err)
	}
	h.loadChats()
	if err := h.writeKnownHosts(); err != nil {
		return nil, err
	}
	return h, nil
}

// saveLocked writes the registry and the known_hosts file. Caller holds h.mu.
func (h *deskHub) saveLocked() error {
	list := make([]*deskAgent, 0, len(h.agents))
	for _, ag := range h.agents {
		list = append(list, ag)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	b, _ := json.MarshalIndent(list, "", " ")
	tmp := h.cfg.Registry + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, h.cfg.Registry); err != nil {
		return err
	}
	h.dirty = false
	return h.writeKnownHostsLocked()
}

func (h *deskHub) writeKnownHosts() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.writeKnownHostsLocked()
}

func (h *deskHub) writeKnownHostsLocked() error {
	var sb strings.Builder
	ids := make([]int, 0, len(h.agents))
	for id := range h.agents {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	for _, id := range ids {
		fmt.Fprintf(&sb, "pc-%05d %s\n", id, h.agents[id].Key)
	}
	tmp := h.cfg.KnownHosts + ".tmp"
	if err := os.WriteFile(tmp, []byte(sb.String()), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, h.cfg.KnownHosts)
}

// ---- ed25519 ssh key and signature parsing (no x/crypto dependency) ----

func sshString(b []byte) ([]byte, []byte, bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

func parseEd25519(line string) (ed25519.PublicKey, string, error) {
	f := strings.Fields(line)
	if len(f) < 2 || f[0] != "ssh-ed25519" {
		return nil, "", errors.New("agent key must be ssh-ed25519")
	}
	wire, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return nil, "", err
	}
	typ, rest, ok := sshString(wire)
	if !ok || string(typ) != "ssh-ed25519" {
		return nil, "", errors.New("bad key")
	}
	pk, rest, ok := sshString(rest)
	if !ok || len(pk) != ed25519.PublicKeySize || len(rest) != 0 {
		return nil, "", errors.New("bad key")
	}
	return ed25519.PublicKey(pk), f[0] + " " + f[1], nil
}

func verifySSHSig(pk ed25519.PublicKey, msg []byte, sigB64 string) bool {
	raw, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	format, rest, ok := sshString(raw)
	if !ok || string(format) != "ssh-ed25519" {
		return false
	}
	blob, rest, ok := sshString(rest)
	if !ok || len(rest) != 0 || len(blob) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pk, msg, blob)
}

func fingerprint(key string) string {
	f := strings.Fields(key)
	if len(f) < 2 {
		return ""
	}
	wire, _ := base64.StdEncoding.DecodeString(f[1])
	s := sha256.Sum256(wire)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(s[:])
}

// ---- HTTP side ----

func (h *deskHub) routes(m *http.ServeMux) {
	g := func(f http.HandlerFunc) http.HandlerFunc { return h.a.gate(h.nets, f) }
	m.HandleFunc("/agent/ping", g(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "mcpdesk-ok\n")
	}))
	m.HandleFunc("/agent/link", g(h.handleLink))
	m.HandleFunc("/agent/stream", g(h.handleStream))
	for p := range deskDownloads {
		m.HandleFunc(p, g(h.handleDownload))
	}
	m.HandleFunc("/{$}", g(h.handlePage))
}

func rateOK(m map[string][]time.Time, key string, n int, per time.Duration) bool {
	cut := time.Now().Add(-per)
	l := m[key][:0]
	for _, t := range m[key] {
		if t.After(cut) {
			l = append(l, t)
		}
	}
	if len(l) >= n {
		m[key] = l
		return false
	}
	m[key] = append(l, time.Now())
	return true
}

type agentHello struct {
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
	HW       *deskHW `json:"hw"`
}

type agentState struct {
	T        string `json:"t"`
	Elevated bool   `json:"elevated"`
	Paused   bool   `json:"paused"`
	Sessions int    `json:"sessions"`
	User     string `json:"user"`
	Text     string `json:"text"`    // chat
	Viewing  int    `json:"viewing"` // live screen sessions
}

// evictLocked frees one place: the offline PC nobody has ever used, not seen for the longest time.
func (h *deskHub) evictLocked() bool {
	var old *deskAgent
	for id, ag := range h.agents {
		if !ag.Used && ag.Note == "" && ag.Name == "" && ag.Project == "" && h.live[id] == nil && (old == nil || ag.LastSeen.Before(old.LastSeen)) {
			old = ag
		}
	}
	if old == nil {
		return false
	}
	delete(h.agents, old.ID)
	delete(h.byKey, old.Key)
	return true
}

// pruneRates forgets addresses whose newest event is over an hour old.
func pruneRates(ms ...map[string][]time.Time) {
	for _, m := range ms {
		for k, l := range m {
			if len(l) == 0 || time.Since(l[len(l)-1]) > time.Hour {
				delete(m, k)
			}
		}
	}
}

func (h *deskHub) assignLocked(want int) (int, error) {
	if len(h.agents) >= h.cfg.MaxAgents && !h.evictLocked() {
		return 0, errors.New("на сервере нет мест для новых компьютеров, сообщите оператору")
	}
	if want >= 10000 && want <= 99999 {
		if _, taken := h.agents[want]; !taken {
			return want, nil
		}
	}
	for i := 0; i < 1000; i++ {
		n, _ := rand.Int(rand.Reader, big.NewInt(90000))
		id := int(n.Int64()) + 10000
		if _, taken := h.agents[id]; !taken {
			return id, nil
		}
	}
	return 0, errors.New("no free id")
}

const maxAgentMsg = 256 << 10 // one JSON message of an agent

// msgReader bounds the bytes read for one message; the caller refills n before each Decode.
type msgReader struct {
	r io.Reader
	n int
}

func (m *msgReader) Read(p []byte) (int, error) {
	if m.n <= 0 {
		return 0, errors.New("agent message too large")
	}
	n, err := m.r.Read(p[:min(len(p), m.n)])
	m.n -= n
	return n, err
}

func (h *deskHub) handleLink(w http.ResponseWriter, r *http.Request) {
	ip := ipKey(clientIP(r))
	ws, err := wsUpgrade(w, r)
	if err != nil {
		return
	}
	defer ws.Close()
	enc := json.NewEncoder(ws)
	lim := &msgReader{r: ws, n: maxAgentMsg}
	dec := json.NewDecoder(lim)
	fail := func(msg string) {
		_ = ws.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_ = enc.Encode(map[string]string{"t": "error", "msg": msg})
	}
	nonce := randToken(24)
	_ = ws.SetDeadline(time.Now().Add(20 * time.Second))
	if err := enc.Encode(map[string]string{"t": "challenge", "nonce": nonce, "server": "mcpgw " + version}); err != nil {
		return
	}
	var hello agentHello
	if err := dec.Decode(&hello); err != nil || hello.T != "hello" {
		return
	}
	pk, key, err := parseEd25519(hello.Key)
	if err != nil || !verifySSHSig(pk, []byte("mcpdesk-link\x00"+nonce), hello.Sig) {
		h.a.audit.log(map[string]any{"ev": "desk_auth_fail", "ip": ip})
		fail("подпись не прошла проверку")
		return
	}
	h.mu.Lock()
	id, known := h.byKey[key]
	if !known {
		if !rateOK(h.regTimes, ip, 10, time.Hour) {
			h.mu.Unlock()
			fail("слишком много новых подключений с этого адреса, попробуйте позже")
			return
		}
		if id, err = h.assignLocked(hello.WantID); err != nil {
			h.mu.Unlock()
			fail(err.Error())
			return
		}
		h.agents[id] = &deskAgent{ID: id, Key: key, First: time.Now()}
		h.byKey[key] = id
	}
	if len(h.live) >= h.cfg.MaxOnline && h.live[id] == nil {
		h.mu.Unlock()
		fail("сервер перегружен, попробуйте позже")
		return
	}
	ag := h.agents[id]
	ag.Host, ag.User, ag.OS, ag.Ver, ag.Mode = clipS(hello.Host, 64), clipS(hello.User, 96), clipS(hello.OS, 96), clipS(hello.Ver, 24), clipS(hello.Mode, 16)
	ag.IP, ag.LastSeen, ag.Elevated = ip, time.Now(), hello.Elevated
	if hello.HW != nil {
		ag.HW = hello.HW.clean()
	}
	lv := &deskLive{id: id, conn: ws, out: make(chan any, 32), since: time.Now(), ip: ip, paused: hello.Paused,
		sessions: hello.Sessions, elevated: hello.Elevated, user: ag.User, done: make(chan struct{})}
	old := h.live[id]
	h.live[id] = lv
	if !known {
		if err := h.saveLocked(); err != nil {
			log.Printf("desk registry save: %v", err)
		}
	} else {
		h.dirty = true
	}
	now := *ag // for the audit log: the record itself may be read only under h.mu
	h.mu.Unlock()
	if old != nil { // a new copy (elevated restart, update, the service) takes over
		select {
		case old.out <- map[string]string{"t": "bye", "msg": "replaced"}:
		default:
		}
		go func() { time.Sleep(2 * time.Second); old.conn.Close() }()
	}
	h.a.audit.log(map[string]any{"ev": "desk_online", "id": id, "new": !known, "ip": ip, "host": now.Host, "user": now.User, "mode": now.Mode, "ver": now.Ver, "elevated": now.Elevated})
	go h.a.autoUpdate(lv)
	defer func() {
		h.mu.Lock()
		if h.live[id] == lv {
			delete(h.live, id)
			if a := h.agents[id]; a != nil {
				a.LastSeen = time.Now()
				h.dirty = true
			}
		}
		h.mu.Unlock()
		close(lv.done)
		h.a.audit.log(map[string]any{"ev": "desk_offline", "id": id, "secs": int(time.Since(lv.since).Seconds())})
	}()
	_ = ws.SetDeadline(time.Time{})
	if err := enc.Encode(map[string]any{"t": "welcome", "id": id}); err != nil {
		return
	}
	h.mu.Lock()
	h.chatLocked(id)
	h.chatDeliverLocked(id) // messages written while the PC was offline
	h.mu.Unlock()
	go func() { // writer: queued messages and a ping every 30 s
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			var m any
			select {
			case <-lv.done:
				return
			case m = <-lv.out:
			case <-t.C:
				m = map[string]string{"t": "ping"}
			}
			_ = ws.SetWriteDeadline(time.Now().Add(20 * time.Second))
			if err := enc.Encode(m); err != nil {
				ws.Close()
				return
			}
		}
	}()
	for {
		_ = ws.SetReadDeadline(time.Now().Add(100 * time.Second))
		lim.n = maxAgentMsg
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return
		}
		var st agentState
		if json.Unmarshal(raw, &st) != nil {
			return
		}
		switch st.T {
		case "chat", "call":
			h.mu.Lock()
			ok := rateOK(h.chatT, strconv.Itoa(id), 30, time.Minute)
			h.mu.Unlock()
			if ok {
				h.chatFromAgent(id, st.Text, st.T == "call")
			}
		case "state":
			lv.mu.Lock()
			lv.paused, lv.sessions, lv.elevated, lv.viewing = st.Paused, st.Sessions, st.Elevated, st.Viewing
			if st.User != "" {
				lv.user = clipS(st.User, 96)
			}
			lv.mu.Unlock()
			h.mu.Lock()
			if a := h.agents[id]; a != nil {
				a.Elevated = st.Elevated
				if st.User != "" {
					a.User = clipS(st.User, 96)
				}
			}
			h.mu.Unlock()
		}
	}
}

func (h *deskHub) handleStream(w http.ResponseWriter, r *http.Request) {
	tok := r.Header.Get("X-Desk-Token")
	h.mu.Lock()
	ch, ok := h.pending[tok]
	delete(h.pending, tok)
	h.mu.Unlock()
	if !ok || tok == "" {
		http.Error(w, "unknown stream", http.StatusForbidden)
		return
	}
	ws, err := wsUpgrade(w, r)
	if err != nil {
		return
	}
	select {
	case ch <- ws:
	case <-time.After(2 * time.Second): // the caller gave up
		ws.Close()
	}
}

// openStream asks an online agent for a new stream (an SSH connection to splice).
func (h *deskHub) openStream(id int) (net.Conn, error) { return h.openStreamTo(id, "") }

// relayMinVer is the first mcpwin that relays to devices on the PC's network; older agents
// would answer a relay request with their own SSH server.
const relayMinVer = "0.2.6"

// agent returns a copy of the PC's record (the original may be read only under h.mu) and its connection, if any.
func (h *deskHub) agent(id int) (deskAgent, *deskLive, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ag := h.agents[id]
	if ag == nil {
		return deskAgent{}, nil, false
	}
	return *ag, h.live[id], true
}

// relayReady says whether pc-<id> can relay a device login.
func (h *deskHub) relayReady(id int) error {
	ag, lv, known := h.agent(id)
	switch {
	case !known:
		return fmt.Errorf("pc-%05d is not registered", id)
	case lv == nil:
		return fmt.Errorf("pc-%05d is offline", id)
	case verLess(ag.Ver, relayMinVer):
		return fmt.Errorf("pc-%05d runs mcpwin %s; logins through a PC need %s or newer (rd op=update)", id, ag.Ver, relayMinVer)
	}
	return nil
}

// verLess compares dotted versions numerically ("0.2.10" > "0.2.9").
func verLess(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < max(len(pa), len(pb)); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x < y
		}
	}
	return false
}

// bufConn is a stream whose first line was already read.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// openRelay asks pc-<id> for a TCP connection to target (host:port on the PC's network). The agent
// answers "OK" or "ERR <reason>" on the stream before the device's bytes.
func (h *deskHub) openRelay(ctx context.Context, id int, target string) (net.Conn, error) {
	if err := h.relayReady(id); err != nil {
		return nil, err
	}
	s, err := h.openStreamTo(id, target)
	if err != nil {
		return nil, err
	}
	dl := time.Now().Add(25 * time.Second)
	if t, ok := ctx.Deadline(); ok && t.Before(dl) {
		dl = t
	}
	_ = s.SetReadDeadline(dl)
	br := bufio.NewReader(s)
	line, err := br.ReadString('\n')
	_ = s.SetReadDeadline(time.Time{})
	if err != nil {
		s.Close()
		return nil, fmt.Errorf("pc-%05d did not answer the relay request", id)
	}
	if line = strings.TrimSpace(line); line != "OK" {
		s.Close()
		return nil, fmt.Errorf("pc-%05d: %s", id, clip(strings.TrimPrefix(line, "ERR "), 200))
	}
	return &bufConn{Conn: s, r: br}, nil
}

func (h *deskHub) openStreamTo(id int, dial string) (net.Conn, error) {
	return h.openStreamMsg(id, func(tok string) any { return deskOpenMsg(tok, dial) }, 20*time.Second)
}

// openStreamMsg asks pc-<id> for a stream with the given open message and waits up to wait for it.
func (h *deskHub) openStreamMsg(id int, msg func(tok string) any, wait time.Duration) (net.Conn, error) {
	h.mu.Lock()
	lv := h.live[id]
	if lv == nil {
		known := h.agents[id] != nil // read the map before the lock is released
		h.mu.Unlock()
		if !known {
			return nil, fmt.Errorf("pc-%05d is not registered", id)
		}
		return nil, fmt.Errorf("pc-%05d is offline (the program is not running or has no network)", id)
	}
	lv.mu.Lock()
	paused := lv.paused
	lv.mu.Unlock()
	if paused {
		h.mu.Unlock()
		return nil, fmt.Errorf("pc-%05d: the user paused access", id)
	}
	tok := randToken(24)
	ch := make(chan net.Conn) // unbuffered: a late stream has no receiver and is closed by handleStream
	h.pending[tok] = ch
	if a := h.agents[id]; a != nil && !a.Used {
		a.Used, h.dirty = true, true
	}
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.pending, tok)
		h.mu.Unlock()
	}()
	select {
	case lv.out <- msg(tok):
	case <-time.After(5 * time.Second):
		return nil, errors.New("agent link is busy")
	}
	select {
	case c := <-ch:
		return c, nil
	case <-lv.done:
		return nil, fmt.Errorf("pc-%05d went offline", id)
	case <-time.After(wait):
		return nil, fmt.Errorf("pc-%05d did not open a session in time", id)
	}
}

// serveSocket accepts "mcpgw desk-pipe" connections from ssh's ProxyCommand.
func (h *deskHub) serveSocket(ctx context.Context) error {
	_ = os.Remove(h.cfg.Socket)
	ln, err := net.Listen("unix", h.cfg.Socket)
	if err != nil {
		return err
	}
	_ = os.Chmod(h.cfg.Socket, 0o600)
	go func() { <-ctx.Done(); ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				time.Sleep(100 * time.Millisecond)
				continue
			}
			go h.pipeConn(c)
		}
	}()
	return nil
}

func (h *deskHub) pipeConn(c net.Conn) {
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	f := strings.Fields(line) // "<id>" = the PC's own SSH server, "<id> <host:port>" = a device on its network
	if len(f) < 1 || len(f) > 2 {
		io.WriteString(c, "ERR bad request\n")
		return
	}
	id, err := strconv.Atoi(f[0])
	if err != nil {
		io.WriteString(c, "ERR bad id\n")
		return
	}
	var s net.Conn
	if len(f) == 2 {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		s, err = h.openRelay(ctx, id, f[1])
		cancel()
	} else {
		s, err = h.openStream(id)
	}
	if err != nil {
		io.WriteString(c, "ERR "+err.Error()+"\n")
		return
	}
	defer s.Close()
	if _, err := io.WriteString(c, "OK\n"); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(s, br); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, s); done <- struct{}{} }()
	<-done
}

func deskOpenMsg(tok, dial string) map[string]string {
	m := map[string]string{"t": "open", "tok": tok}
	if dial != "" {
		m["dial"] = dial
	}
	return m
}

// runDeskPipe is ssh's ProxyCommand: mcpgw desk-pipe <socket> <id> [<host:port> on the PC's network].
func runDeskPipe(args []string) int {
	if len(args) != 2 && len(args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: mcpgw desk-pipe <socket> <id> [host:port]")
		return 2
	}
	req := strings.Join(args[1:], " ")
	c, err := net.Dial("unix", args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcpgw desk-pipe:", err)
		return 1
	}
	defer c.Close()
	if _, err := io.WriteString(c, req+"\n"); err != nil {
		return 1
	}
	br := bufio.NewReader(c)
	_ = c.SetReadDeadline(time.Now().Add(40 * time.Second))
	line, err := br.ReadString('\n')
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcpgw desk-pipe: no answer from the gateway")
		return 1
	}
	if !strings.HasPrefix(line, "OK") {
		fmt.Fprintln(os.Stderr, "mcpdesk: "+strings.TrimSpace(strings.TrimPrefix(line, "ERR ")))
		return 1
	}
	_ = c.SetReadDeadline(time.Time{})
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(c, os.Stdin); done <- struct{}{} }()
	go func() { _, _ = io.Copy(os.Stdout, br); done <- struct{}{} }()
	<-done
	return 0
}

// maintain saves lastSeen changes and forgets ids nobody used.
func (h *deskHub) maintain() {
	h.mu.Lock()
	defer h.mu.Unlock()
	pruneRates(h.regTimes, h.dlTimes, h.chatT)
	cut := time.Now().AddDate(0, 0, -h.cfg.ForgetDays)
	for id, ag := range h.agents {
		if !ag.Used && ag.Note == "" && h.live[id] == nil && ag.LastSeen.Before(cut) {
			delete(h.agents, id)
			delete(h.byKey, ag.Key)
			h.dirty = true
		}
	}
	if h.dirty {
		if err := h.saveLocked(); err != nil {
			log.Printf("desk registry save: %v", err)
		}
	}
}

// ---- download ----

// binary is the agent as served: the program, then (full builds) the view module ("MCPVIEW1" block),
// then the configuration block ("MCPDESK1"). quiet = no server name or address on the PC.
func (h *deskHub) binary(quiet ...bool) ([]byte, string, error) {
	return h.build(len(quiet) > 0 && quiet[0], false)
}

func (h *deskHub) build(quiet, full bool) ([]byte, string, error) {
	v := 0
	if quiet {
		v = 1
	}
	var mod []byte
	var modT time.Time
	if full {
		v += 2
		var err error
		if mod, _, modT, err = h.module(); err != nil {
			return nil, "", err
		}
	}
	h.binMu.Lock()
	defer h.binMu.Unlock()
	st, err := os.Stat(h.cfg.Binary)
	if err != nil {
		return nil, "", err
	}
	if h.binCache[v] != nil && st.ModTime().Equal(h.binMod[v]) && modT.Equal(h.binModV[v]) {
		return h.binCache[v], h.binSum[v], nil
	}
	b, err := os.ReadFile(h.cfg.Binary)
	if err != nil {
		return nil, "", err
	}
	if len(b) < 2 || string(b[:2]) != "MZ" {
		return nil, "", errors.New("desk binary is not a Windows program")
	}
	trailer, _ := json.Marshal(map[string]any{"url": h.cfg.AgentURL, "name": h.cfg.Name,
		"ro_keys": []string{h.roPub}, "rw_keys": []string{h.rwPub}, "tls_pin": h.cfg.TLSPin, "hide": quiet})
	out := make([]byte, 0, len(b)+len(mod)+len(trailer)+24)
	out = append(out, b...)
	if full {
		out = append(out, mod...)
		out = binary.LittleEndian.AppendUint32(out, uint32(len(mod)))
		out = append(out, "MCPVIEW1"...)
	}
	out = append(out, trailer...)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(trailer)))
	out = append(out, "MCPDESK1"...)
	sum := sha256.Sum256(out)
	h.binCache[v], h.binMod[v], h.binModV[v], h.binSum[v] = out, st.ModTime(), modT, hex.EncodeToString(sum[:])
	return out, h.binSum[v], nil
}

// deskDownloads: path -> quiet. With view_binary set every link carries the screen-control module.
var deskDownloads = map[string]bool{
	"/dl/mcp016desk.exe": false,
	"/dl/mcpdesk.exe":    false, // links from v0.3.0
	"/dl/help.exe":       true,  // quiet build: no server name or address on the PC
	// links from v0.7.0, no longer shown
	"/dl/mcp016desk-full.exe": false,
	"/dl/help-full.exe":       true,
}

func (h *deskHub) handleDownload(w http.ResponseWriter, r *http.Request) {
	ip := ipKey(clientIP(r))
	h.mu.Lock()
	ok := rateOK(h.dlTimes, ip, 20, time.Hour)
	h.mu.Unlock()
	if !ok {
		http.Error(w, "too many downloads, try later", http.StatusTooManyRequests)
		return
	}
	quiet, known := deskDownloads[r.URL.Path]
	if !known {
		http.NotFound(w, r)
		return
	}
	b, _, err := h.build(quiet, h.cfg.ViewBinary != "")
	if err != nil {
		log.Printf("desk download: %v", err)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/vnd.microsoft.portable-executable")
	fn := path.Base(r.URL.Path)
	if fn == "mcpdesk.exe" {
		fn = "mcp016desk.exe"
	}
	w.Header().Set("Content-Disposition", "attachment; filename=\""+fn+"\"")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	_, _ = w.Write(b)
}

const deskPage = `<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Удалённая помощь · {{name}}</title><style>
body{margin:0;font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;background:#0d1117;color:#e6edf3;display:flex;min-height:100vh;align-items:center;justify-content:center}
main{max-width:600px;padding:32px;margin:16px;background:#161b22;border:1px solid #30363d;border-radius:14px}
h1{margin:0 0 4px;font-size:26px}.sub{color:#8b949e;margin:0 0 24px}
a.btn{display:inline-block;background:#238636;color:#fff;text-decoration:none;font-weight:600;padding:14px 26px;border-radius:10px;font-size:18px}
a.btn.alt{background:#30363d}a.btn.alt:hover{background:#3d444d}
.btns{display:flex;flex-wrap:wrap;gap:10px}.btns a.btn{margin:0}.btns a.btn small{display:block;font-size:12px;font-weight:400;opacity:.85}
a.btn:hover{background:#2ea043}ol{padding-left:22px;margin:24px 0}li{margin:8px 0}.small{color:#8b949e;font-size:13px;word-break:break-all}
b{color:#56d4dd}</style></head><body><main>
<h1>◆ Удалённая помощь</h1><p class="sub">сервер {{name}}</p>
<div class="btns"><a class="btn" href="/dl/mcp016desk.exe">Скачать для Windows<small>показывает имя сервера</small></a>
<a class="btn alt" href="/dl/help.exe">Скачать для Windows (скрытая)<small>без имени и адреса сервера</small></a></div>
<ol><li>Скачайте и запустите программу (<b>mcp016desk.exe</b> или <b>help.exe</b>). Windows спросит разрешение на права администратора — лучше разрешить, но можно и отказаться.</li>
<li>В окне программы появится <b>ID из 5 цифр</b> — назовите его оператору (кнопка «Копировать ID» скопирует его).</li>
<li>Пока окно открыто, оператор может помочь. Все его действия видны в окне; <b>P</b> — пауза, закрыть окно — отключить доступ.</li></ol>
<p class="small">Если Windows предупредит о неизвестном издателе: «Подробнее» → «Выполнить в любом случае».<br>{{sums}}</p>
</main></body></html>`

func (h *deskHub) handlePage(w http.ResponseWriter, r *http.Request) {
	var sums []string
	for _, v := range []struct {
		name  string
		quiet bool
	}{{"SHA-256", false}, {"SHA-256 (скрытая)", true}} {
		_, sum, err := h.build(v.quiet, h.cfg.ViewBinary != "")
		if err != nil {
			sum = "недоступно"
		}
		sums = append(sums, v.name+": "+sum)
	}
	page := strings.NewReplacer("{{name}}", htmlEsc(h.cfg.Name), "{{sums}}", strings.Join(sums, "<br>")).Replace(deskPage)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	io.WriteString(w, page)
}

func htmlEsc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;").Replace(s)
}

// ---- ssh integration ----

var deskHostRe = regexp.MustCompile(`^pc-?(\d{5})$`)

// deskHost turns "pc-48213" into a host entry that ssh reaches through desk-pipe.
func (a *App) deskHost(name string) (HostCfg, bool) {
	if a.desk == nil {
		return HostCfg{}, false
	}
	m := deskHostRe.FindStringSubmatch(name)
	if m == nil {
		return HostCfg{}, false
	}
	id, _ := strconv.Atoi(m[1])
	ag, _, known := a.desk.agent(id)
	if !known {
		return HostCfg{}, false
	}
	hc := HostCfg{Addr: fmt.Sprintf("pc-%05d", id), Port: 22, Desc: "mcp016desk " + ag.Host, OS: "windows", SCPLegacy: true,
		ROUser: "mcp", ROKey: a.cfg.Desk.ROKey, RWUser: "mcp", RWKey: a.cfg.Desk.RWKey, deskID: id}
	if ag.Project != "" {
		hc.Group, hc.LogNode = ag.Project, fmt.Sprintf("projects/%s/pcs/pc-%05d", ag.Project, id)
	}
	return hc, true
}

func (a *App) deskSSHOpts(h HostCfg) []string {
	exe, _ := os.Executable()
	return []string{"-o", "UserKnownHostsFile=" + a.cfg.Desk.KnownHosts, "-o", "CheckHostIP=no",
		"-o", fmt.Sprintf("ProxyCommand=%s desk-pipe %s %05d", filepath.ToSlash(exe), filepath.ToSlash(a.cfg.Desk.Socket), h.deskID)}
}

func (a *App) deskList() string {
	if a.desk == nil {
		return ""
	}
	h := a.desk
	h.mu.Lock()
	defer h.mu.Unlock()
	ids := make([]int, 0, len(h.agents))
	for id := range h.agents {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		li, lj := h.live[ids[i]] != nil, h.live[ids[j]] != nil
		if li != lj {
			return li
		}
		return h.agents[ids[i]].LastSeen.After(h.agents[ids[j]].LastSeen)
	})
	var sb strings.Builder
	online := 0
	for _, id := range ids {
		ag := h.agents[id]
		lv := h.live[id]
		state := "offline " + time.Since(ag.LastSeen).Round(time.Minute).String()
		rights := "user"
		if ag.Elevated {
			rights = "admin"
		}
		extra := ""
		if lv != nil {
			online++
			lv.mu.Lock()
			state = "online " + time.Since(lv.since).Round(time.Second).String()
			if lv.paused {
				state += " PAUSED"
			}
			if lv.sessions > 0 {
				state += fmt.Sprintf(" sessions=%d", lv.sessions)
			}
			lv.mu.Unlock()
		}
		if ag.Note != "" {
			extra = " note=" + strconv.Quote(ag.Note)
		}
		if ag.Name != "" {
			extra = " name=" + strconv.Quote(ag.Name) + extra
		}
		if ag.Project != "" {
			extra = " project=" + ag.Project + extra
		}
		fmt.Fprintf(&sb, "pc-%05d\t%s\t%s\t%s\tuser=%s\t%s\t%s\tv%s\tip=%s%s\n", id, state, ag.Mode, rights, ag.User, ag.Host, ag.OS, ag.Ver, ag.IP, extra)
	}
	if len(ids) == 0 {
		return "no PCs yet: users download the agent from " + a.cfg.Desk.AgentURL + "/\n"
	}
	return fmt.Sprintf("%d PCs, %d online (agents: %s/)\n", len(ids), online, a.cfg.Desk.AgentURL) + sb.String()
}

func (a *App) deskForget(id int) (string, error) {
	h := a.desk
	h.mu.Lock()
	ag := h.agents[id]
	if ag == nil {
		h.mu.Unlock()
		return "", fmt.Errorf("pc-%05d is not registered", id)
	}
	delete(h.agents, id)
	delete(h.byKey, ag.Key)
	lv := h.live[id]
	err := h.saveLocked()
	h.mu.Unlock()
	if lv != nil {
		select {
		case lv.out <- map[string]string{"t": "bye", "msg": "forgotten"}:
		default:
		}
		go func() { time.Sleep(2 * time.Second); lv.conn.Close() }()
	}
	return fmt.Sprintf("pc-%05d forgotten; if the program is started again it registers anew", id), err
}

func (a *App) deskNote(id int, note string) (string, error) {
	h := a.desk
	h.mu.Lock()
	defer h.mu.Unlock()
	ag := h.agents[id]
	if ag == nil {
		return "", fmt.Errorf("pc-%05d is not registered", id)
	}
	ag.Note = clip(strings.TrimSpace(note), 200)
	return fmt.Sprintf("note of pc-%05d set", id), h.saveLocked()
}

func (a *App) deskTell(id int, text string) {
	h := a.desk
	h.mu.Lock()
	lv := h.live[id]
	h.mu.Unlock()
	if lv != nil {
		select {
		case lv.out <- map[string]string{"t": "note", "note": clip(text, 300)}:
		default:
		}
	}
}

// clipS drops control characters and clips: for text that agents report about themselves.
func clipS(s string, n int) string {
	return clip(strings.Map(func(r rune) rune {
		if r < 32 {
			return -1
		}
		return r
	}, s), n)
}

// deskName sets the operator's name for a PC ("" clears it); names are unique, case-insensitively.
func (a *App) deskName(id int, name string) (string, error) {
	h := a.desk
	name = clipS(strings.TrimSpace(name), 60)
	h.mu.Lock()
	defer h.mu.Unlock()
	ag := h.agents[id]
	if ag == nil {
		return "", fmt.Errorf("pc-%05d is not registered", id)
	}
	if name != "" {
		for oid, o := range h.agents {
			if oid != id && strings.EqualFold(o.Name, name) {
				return "", fmt.Errorf("имя %q уже у pc-%05d", name, oid)
			}
		}
	}
	ag.Name = name
	if name == "" {
		return fmt.Sprintf("имя pc-%05d убрано", id), h.saveLocked()
	}
	return fmt.Sprintf("pc-%05d теперь называется %q", id, name), h.saveLocked()
}

var deskProjectRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,39}$`)

// deskProject puts a PC into a kb project ("" takes it out).
func (a *App) deskProject(id int, p string) (string, error) {
	p = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(p), "projects/")))
	if p != "" && !deskProjectRe.MatchString(p) {
		return "", fmt.Errorf("проект %q: латинские буквы, цифры, '-', '_' или '.', до 40 символов", p)
	}
	h := a.desk
	h.mu.Lock()
	defer h.mu.Unlock()
	ag := h.agents[id]
	if ag == nil {
		return "", fmt.Errorf("pc-%05d is not registered", id)
	}
	ag.Project = p
	if p == "" {
		return fmt.Sprintf("pc-%05d убран из проекта", id), h.saveLocked()
	}
	return fmt.Sprintf("pc-%05d в проекте %s (журнал: projects/%s/pcs/pc-%05d, группа @%s)", id, p, p, id, p), h.saveLocked()
}

// deskGroup: the online PCs of a project, for hosts:"@project".
func (a *App) deskGroup(g string) []string {
	if a.desk == nil {
		return nil
	}
	h := a.desk
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for id, ag := range h.agents {
		if ag.Project == g && h.live[id] != nil {
			out = append(out, fmt.Sprintf("pc-%05d", id))
		}
	}
	sort.Strings(out)
	return out
}
