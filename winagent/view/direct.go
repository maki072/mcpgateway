//go:build windows

package main

// Direct connection to the operator app, for when the two see each other (VPN, the same network, a port the
// operator's router opened by UPnP). The session always starts through the gateway; the operator app then
// sends, over that already authenticated path, the addresses where it listens, a one-time token and the
// fingerprint of its throw-away TLS certificate. The module dials out (nothing listens on this PC), checks the
// certificate, presents the token, and moves the picture and input to the direct path. If it breaks, the
// session continues through the gateway.

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"time"
)

type directOffer struct {
	Cands []string `json:"cands"` // host:port
	Tok   string   `json:"tok"`
	FP    string   `json:"fp"` // hex SHA-256 of the operator's certificate (DER)
}

func dialDirect(ctx context.Context, o directOffer) (net.Conn, string, error) {
	fp, err := hex.DecodeString(strings.ToLower(o.FP))
	if err != nil || len(fp) != 32 || len(o.Tok) < 16 || len(o.Tok) > 128 || len(o.Cands) == 0 {
		return nil, "", errors.New("bad offer")
	}
	cfg := &tls.Config{
		InsecureSkipVerify: true, // the certificate is pinned below
		MinVersion:         tls.VersionTLS13,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no certificate")
			}
			s := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(s[:], fp) != 1 {
				return errors.New("certificate mismatch")
			}
			return nil
		},
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	type res struct {
		c    net.Conn
		addr string
		err  error
	}
	ch := make(chan res, len(o.Cands))
	n := 0
	for _, a := range o.Cands {
		if n == 8 {
			break
		}
		n++
		go func(addr string) {
			d := &net.Dialer{Timeout: 4 * time.Second}
			raw, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				ch <- res{err: err}
				return
			}
			c := tls.Client(raw, cfg)
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if err := c.HandshakeContext(ctx); err != nil {
				raw.Close()
				ch <- res{err: err}
				return
			}
			if _, err := c.Write([]byte("MCPVIEWD " + o.Tok + "\n")); err != nil {
				c.Close()
				ch <- res{err: err}
				return
			}
			line, err := readLineRaw(c)
			if err != nil || line != "OK" {
				c.Close()
				ch <- res{err: errors.New("refused")}
				return
			}
			_ = c.SetDeadline(time.Time{})
			ch <- res{c: c, addr: addr}
		}(a)
	}
	var first error
	var win *res
	for i := 0; i < n; i++ {
		r := <-ch
		if r.c != nil && win == nil {
			win = &r
			cancel() // the others give up
			continue
		}
		if r.c != nil {
			r.c.Close()
		}
		if first == nil && r.err != nil {
			first = r.err
		}
	}
	if win != nil {
		return win.c, win.addr, nil
	}
	if first == nil {
		first = errors.New("no answer")
	}
	return nil, "", first
}

// readLineRaw reads one line byte by byte, so that nothing after it is swallowed.
func readLineRaw(c net.Conn) (string, error) {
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
