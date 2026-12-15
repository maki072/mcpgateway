//go:build windows

package main

// Direct connection: this app listens (TLS with a throw-away certificate), the screen module on the PC dials
// in. The page asks for an offer (opDirect), opens a local WebSocket to this app, and sends the offer to the
// PC through the gateway. The module checks the certificate fingerprint and presents the one-time token;
// this app then joins the two. Nothing is trusted that did not come through the gateway session first.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

type offer struct {
	URL   string   `json:"url"` // ws://127.0.0.1:port/d/<key> for the page
	Cands []string `json:"cands"`
	Tok   string   `json:"tok"`
	FP    string   `json:"fp"`
}

type directSrv struct {
	once    sync.Once
	err     error
	ln      net.Listener
	port    int
	fp      string
	cfg     *tls.Config
	ws      net.Listener
	wsPort  int
	mu      sync.Mutex
	byKey   map[string]string        // page key -> token
	waiting map[string]chan net.Conn // token -> the module's connection
	upnp    *upnpMap
	origin  string
}

var direct = &directSrv{byKey: map[string]string{}, waiting: map[string]chan net.Conn{}}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (d *directSrv) start() error {
	d.once.Do(func() {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			d.err = err
			return
		}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
		if err != nil {
			d.err = err
			return
		}
		s := sha256.Sum256(der)
		d.fp = hex.EncodeToString(s[:])
		d.cfg = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13}
		// a fixed port first, so that a port forwarded on the router by hand keeps working
		for _, a := range []string{":47016", ":47017", ":47018", ":0"} {
			if d.ln, err = net.Listen("tcp", a); err == nil {
				break
			}
		}
		if err != nil {
			d.err = err
			return
		}
		d.port = d.ln.Addr().(*net.TCPAddr).Port
		go d.accept()
		if d.ws, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			d.err = err
			return
		}
		d.wsPort = d.ws.Addr().(*net.TCPAddr).Port
		go http.Serve(d.ws, http.HandlerFunc(d.serveWS))
		d.upnp = newUpnp()
		go d.upnp.open(d.port)
	})
	return d.err
}

func (d *directSrv) close() {
	if d.upnp != nil {
		d.upnp.close()
	}
}

// maxPending caps the handshakes in progress at once.
const maxPending = 16

func (d *directSrv) accept() {
	sem := make(chan struct{}, maxPending)
	for {
		raw, err := d.ln.Accept()
		if err != nil {
			return
		}
		d.mu.Lock()
		idle := len(d.waiting) == 0
		d.mu.Unlock()
		if idle { // nobody expects the module: no handshake for strangers
			raw.Close()
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			raw.Close()
			continue
		}
		go func() {
			defer func() { <-sem }()
			c := tls.Server(raw, d.cfg)
			_ = c.SetDeadline(time.Now().Add(4 * time.Second))
			line, err := readLine(c)
			tok, ok := strings.CutPrefix(line, "MCPVIEWD ")
			d.mu.Lock()
			ch := d.waiting[tok]
			delete(d.waiting, tok)
			d.mu.Unlock()
			if err != nil || !ok || ch == nil {
				c.Close()
				return
			}
			if _, err := c.Write([]byte("OK\n")); err != nil {
				c.Close()
				return
			}
			_ = c.SetDeadline(time.Time{})
			ch <- c
		}()
	}
}

func readLine(c net.Conn) (string, error) {
	var sb strings.Builder
	b := make([]byte, 1)
	for sb.Len() < 256 {
		if _, err := c.Read(b); err != nil {
			return "", err
		}
		if b[0] == '\n' {
			return strings.TrimSpace(sb.String()), nil
		}
		sb.WriteByte(b[0])
	}
	return "", errors.New("line too long")
}

// candidates: this PC's addresses (LAN, VPN tunnels) and the router's outside address if UPnP opened a port.
func (d *directSrv) candidates() []string {
	var out []string
	if d.upnp != nil {
		if ext := d.upnp.external(); ext != "" {
			out = append(out, ext)
		}
	}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 || virtualAdapter(i.Name) {
			continue
		}
		as, _ := i.Addrs()
		for _, a := range as {
			n, ok := a.(*net.IPNet)
			if !ok || n.IP.IsLinkLocalUnicast() || n.IP.IsLoopback() {
				continue
			}
			if n.IP.To4() == nil && !n.IP.IsGlobalUnicast() {
				continue
			}
			out = append(out, net.JoinHostPort(n.IP.String(), strconv.Itoa(d.port)))
		}
	}
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}

func (d *directSrv) offer(base string) (*offer, error) {
	if err := d.start(); err != nil {
		return nil, err
	}
	cands := d.candidates()
	if len(cands) == 0 {
		return nil, errors.New("no addresses")
	}
	tok, key := randHex(24), randHex(24)
	d.mu.Lock()
	d.origin = base
	d.byKey[key] = tok
	d.mu.Unlock()
	time.AfterFunc(2*time.Minute, func() { // an offer nobody used
		d.mu.Lock()
		delete(d.byKey, key)
		delete(d.waiting, tok)
		d.mu.Unlock()
	})
	return &offer{URL: fmt.Sprintf("ws://127.0.0.1:%d/d/%s", d.wsPort, key), Cands: cands, Tok: tok, FP: d.fp}, nil
}

var upgrader = websocket.Upgrader{ReadBufferSize: 64 << 10, WriteBufferSize: 64 << 10,
	CheckOrigin: func(r *http.Request) bool {
		direct.mu.Lock()
		defer direct.mu.Unlock()
		return r.Header.Get("Origin") == direct.origin
	}}

// serveWS joins the page's local WebSocket and the module's direct connection.
func (d *directSrv) serveWS(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimPrefix(r.URL.Path, "/d/")
	d.mu.Lock()
	tok, ok := d.byKey[key]
	delete(d.byKey, key)
	ch := make(chan net.Conn, 1)
	if ok {
		d.waiting[tok] = ch
	}
	d.mu.Unlock()
	if !ok {
		http.Error(w, "unknown", 404)
		return
	}
	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer ws.Close()
	var c net.Conn
	select {
	case c = <-ch:
	case <-time.After(30 * time.Second):
		d.mu.Lock()
		delete(d.waiting, tok)
		d.mu.Unlock()
		go func() { // a module that connected at the last moment
			select {
			case c := <-ch:
				c.Close()
			case <-time.After(time.Second):
			}
		}()
		return
	}
	defer c.Close()
	go func() {
		b := make([]byte, 64<<10)
		for {
			n, err := c.Read(b)
			if n > 0 {
				if ws.WriteMessage(websocket.BinaryMessage, b[:n]) != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		ws.Close()
	}()
	for {
		_, p, err := ws.ReadMessage()
		if err != nil {
			return
		}
		if _, err := c.Write(p); err != nil {
			return
		}
	}
}

// virtualAdapter: host-only switches of hypervisors and containers are of no use to a remote PC and would
// only tell it about this machine's insides (they also crowd real addresses out of the capped list).
func virtualAdapter(name string) bool {
	n := strings.ToLower(name)
	for _, s := range []string{"vethernet", "vmware", "virtualbox", "docker", "hyper-v", "wsl", "bluetooth"} {
		if strings.Contains(n, s) {
			return true
		}
	}
	return false
}
