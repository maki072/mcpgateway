package main

// Minimal RFC 6455 WebSocket used as a byte pipe between mcpgw and the mcpdesk agent.
// The same file is in src/ and winagent/: keep both copies identical.

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	wsGUID     = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsMaxFrame = 1 << 20
	wsChunk    = 32 << 10
)

func wsAccept(key string) string {
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

// wsConn turns a WebSocket into a net.Conn: Read returns the payload of data frames, Write sends binary frames.
type wsConn struct {
	net.Conn
	br     *bufio.Reader
	client bool // client frames are masked
	wmu    sync.Mutex
	rbuf   []byte
	closed bool
	cmu    sync.Mutex
}

func (c *wsConn) writeFrame(op byte, p []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	hdr := make([]byte, 0, 14)
	hdr = append(hdr, 0x80|op)
	mb := byte(0)
	if c.client {
		mb = 0x80
	}
	switch n := len(p); {
	case n < 126:
		hdr = append(hdr, mb|byte(n))
	case n <= 0xFFFF:
		hdr = append(hdr, mb|126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, mb|127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	if c.client {
		var key [4]byte
		_, _ = rand.Read(key[:])
		hdr = append(hdr, key[:]...)
		m := make([]byte, len(p))
		for i := range p {
			m[i] = p[i] ^ key[i&3]
		}
		p = m
	}
	if _, err := c.Conn.Write(append(hdr, p...)); err != nil {
		return err
	}
	return nil
}

func (c *wsConn) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		k := len(p)
		if k > wsChunk {
			k = wsChunk
		}
		if err := c.writeFrame(0x2, p[:k]); err != nil {
			return n, err
		}
		n += k
		p = p[k:]
	}
	return n, nil
}

func (c *wsConn) Ping() error { return c.writeFrame(0x9, nil) }

func (c *wsConn) Close() error {
	c.cmu.Lock()
	if !c.closed {
		c.closed = true
		_ = c.Conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_ = c.writeFrame(0x8, []byte{0x03, 0xE8})
	}
	c.cmu.Unlock()
	return c.Conn.Close()
}

func (c *wsConn) Read(p []byte) (int, error) {
	for len(c.rbuf) == 0 {
		var h [2]byte
		if _, err := io.ReadFull(c.br, h[:]); err != nil {
			return 0, err
		}
		op := h[0] & 0x0F
		masked := h[1]&0x80 != 0
		if masked == c.client { // the server must mask nothing, the client everything
			return 0, errors.New("websocket: bad masking")
		}
		n := uint64(h[1] & 0x7F)
		switch n {
		case 126:
			var b [2]byte
			if _, err := io.ReadFull(c.br, b[:]); err != nil {
				return 0, err
			}
			n = uint64(binary.BigEndian.Uint16(b[:]))
		case 127:
			var b [8]byte
			if _, err := io.ReadFull(c.br, b[:]); err != nil {
				return 0, err
			}
			n = binary.BigEndian.Uint64(b[:])
		}
		if n > wsMaxFrame {
			return 0, errors.New("websocket: frame too large")
		}
		var key [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, key[:]); err != nil {
				return 0, err
			}
		}
		if op >= 0x8 && n > 125 {
			return 0, errors.New("websocket: control frame too large")
		}
		// memory follows the data that came, not the length that the header promises
		buf := make([]byte, min(n, wsChunk))
		for got := 0; ; {
			if _, err := io.ReadFull(c.br, buf[got:]); err != nil {
				return 0, err
			}
			if got = len(buf); uint64(got) == n {
				break
			}
			buf = append(buf, make([]byte, min(n-uint64(got), uint64(got)))...)
		}
		if masked {
			for i := range buf {
				buf[i] ^= key[i&3]
			}
		}
		switch op {
		case 0x0, 0x1, 0x2:
			c.rbuf = buf
		case 0x8:
			return 0, io.EOF
		case 0x9:
			if err := c.writeFrame(0xA, buf); err != nil {
				return 0, err
			}
		case 0xA:
		default:
			return 0, errors.New("websocket: unknown opcode")
		}
	}
	n := copy(p, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

// wsUpgrade answers a WebSocket handshake and hijacks the connection (server side).
func wsUpgrade(w http.ResponseWriter, r *http.Request) (*wsConn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || r.Header.Get("Sec-WebSocket-Version") != "13" {
		http.Error(w, "websocket only", http.StatusBadRequest)
		return nil, errors.New("not a websocket request")
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if len(key) < 16 || len(key) > 64 {
		http.Error(w, "bad key", http.StatusBadRequest)
		return nil, errors.New("bad websocket key")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "no hijack", http.StatusInternalServerError)
		return nil, errors.New("connection cannot be hijacked (HTTP/2?)")
	}
	nc, brw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	_ = nc.SetDeadline(time.Time{}) // drop the HTTP server's read/write timeouts
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + wsAccept(key) + "\r\n\r\n"
	if _, err := nc.Write([]byte(resp)); err != nil {
		nc.Close()
		return nil, err
	}
	return &wsConn{Conn: nc, br: brw.Reader}, nil
}

// wsClient performs the client handshake over an established (TLS) connection.
func wsClient(nc net.Conn, host, path string, hdr map[string]string) (*wsConn, error) {
	var k [16]byte
	_, _ = rand.Read(k[:])
	key := base64.StdEncoding.EncodeToString(k[:])
	var sb strings.Builder
	sb.WriteString("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + key + "\r\n")
	for h, v := range hdr {
		sb.WriteString(h + ": " + v + "\r\n")
	}
	sb.WriteString("\r\n")
	_ = nc.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := nc.Write([]byte(sb.String())); err != nil {
		return nil, err
	}
	br := bufio.NewReader(nc)
	resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return nil, errors.New("server answered " + resp.Status + ": " + strings.TrimSpace(string(b)))
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != wsAccept(key) {
		return nil, errors.New("websocket: bad accept header")
	}
	_ = nc.SetDeadline(time.Time{})
	return &wsConn{Conn: nc, br: br, client: true}, nil
}
