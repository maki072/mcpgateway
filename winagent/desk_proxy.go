package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ---- system proxy: environment, WinINet settings of the user (manual, PAC, WPAD), WinHTTP machine setting ----

var (
	winhttp                     = windows.NewLazySystemDLL("winhttp.dll")
	procWinHttpGetIEProxyConfig = winhttp.NewProc("WinHttpGetIEProxyConfigForCurrentUser")
	procWinHttpGetDefaultProxy  = winhttp.NewProc("WinHttpGetDefaultProxyConfiguration")
	procWinHttpOpen             = winhttp.NewProc("WinHttpOpen")
	procWinHttpCloseHandle      = winhttp.NewProc("WinHttpCloseHandle")
	procWinHttpGetProxyForUrl   = winhttp.NewProc("WinHttpGetProxyForUrl")
	procGlobalFree              = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalFree")
)

type ieProxyConfig struct {
	AutoDetect    int32
	AutoConfigURL *uint16
	Proxy         *uint16
	ProxyBypass   *uint16
}

type autoProxyOptions struct {
	Flags           uint32
	AutoDetectFlags uint32
	AutoConfigURL   *uint16
	Reserved1       uintptr
	Reserved2       uint32
	AutoLogon       int32
}

type proxyInfo struct {
	AccessType  uint32
	Proxy       *uint16
	ProxyBypass *uint16
}

func takeStr(p *uint16) string {
	if p == nil {
		return ""
	}
	s := windows.UTF16PtrToString(p)
	procGlobalFree.Call(uintptr(unsafe.Pointer(p)))
	return s
}

// ProxyInfo is what the agent uses to reach the gateway.
type ProxyInfo struct {
	Addr   string // host:port, "" = direct
	Source string // where it came from (for the diagnostics)
	User   *url.Userinfo
}

func (p ProxyInfo) String() string {
	if p.Addr == "" {
		return "нет (прямое подключение)"
	}
	return p.Addr + " (" + p.Source + ")"
}

var proxyCache struct {
	sync.Mutex
	at  time.Time
	key string
	val ProxyInfo
}

// pickProxy chooses an entry from a WinINet proxy list ("host:port" or "http=a:1;https=b:2").
func pickProxy(list string) string {
	list = strings.TrimSpace(list)
	if list == "" {
		return ""
	}
	var plain, https string
	for _, part := range strings.FieldsFunc(list, func(r rune) bool { return r == ';' || r == ' ' }) {
		if k, v, ok := strings.Cut(part, "="); ok {
			if strings.EqualFold(k, "https") {
				https = v
			}
			continue
		}
		if plain == "" {
			plain = part
		}
	}
	p := https
	if p == "" {
		p = plain
	}
	p = strings.TrimPrefix(strings.TrimPrefix(p, "http://"), "https://")
	if p != "" && !strings.Contains(p, ":") {
		p += ":80"
	}
	return p
}

// bypassed: host matches the WinINet bypass list (";"-separated, "*" wildcards, "<local>").
func bypassed(host, list string) bool {
	h := strings.ToLower(host)
	for _, b := range strings.FieldsFunc(strings.ToLower(list), func(r rune) bool { return r == ';' || r == ' ' || r == ',' }) {
		if b == "<local>" {
			if !strings.Contains(h, ".") {
				return true
			}
			continue
		}
		if wildMatch(b, h) {
			return true
		}
	}
	return false
}

func wildMatch(pat, s string) bool {
	if pat == "" {
		return false
	}
	if !strings.Contains(pat, "*") {
		return pat == s
	}
	parts := strings.Split(pat, "*")
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for i, p := range parts[1:] {
		if i == len(parts)-2 {
			return strings.HasSuffix(s, p)
		}
		j := strings.Index(s, p)
		if j < 0 {
			return false
		}
		s = s[j+len(p):]
	}
	return true
}

func pacProxy(target string, ie ieProxyConfig, autoURL string) (string, error) {
	agent, _ := windows.UTF16PtrFromString("mcpdesk")
	h, _, e := procWinHttpOpen.Call(uintptr(unsafe.Pointer(agent)), 1, 0, 0, 0) // WINHTTP_ACCESS_TYPE_NO_PROXY
	if h == 0 {
		return "", e
	}
	defer procWinHttpCloseHandle.Call(h)
	opt := autoProxyOptions{AutoLogon: 1}
	if autoURL != "" {
		opt.Flags = 2 // WINHTTP_AUTOPROXY_CONFIG_URL
		opt.AutoConfigURL, _ = windows.UTF16PtrFromString(autoURL)
	} else {
		opt.Flags = 1               // WINHTTP_AUTOPROXY_AUTO_DETECT
		opt.AutoDetectFlags = 1 | 2 // DHCP | DNS_A
	}
	u, _ := windows.UTF16PtrFromString(target)
	var pi proxyInfo
	r, _, e := procWinHttpGetProxyForUrl.Call(h, uintptr(unsafe.Pointer(u)), uintptr(unsafe.Pointer(&opt)), uintptr(unsafe.Pointer(&pi)))
	if r == 0 {
		return "", e
	}
	list := takeStr(pi.Proxy)
	takeStr(pi.ProxyBypass)
	if pi.AccessType != 3 { // not WINHTTP_ACCESS_TYPE_NAMED_PROXY: direct
		return "", nil
	}
	return pickProxy(strings.Split(list, ";")[0]), nil
}

// systemProxy finds the proxy for an https URL. Results are cached for five minutes (WPAD can be slow).
func systemProxy(target string) ProxyInfo {
	u, err := url.Parse(target)
	if err != nil {
		return ProxyInfo{}
	}
	proxyCache.Lock()
	defer proxyCache.Unlock()
	if proxyCache.key == target && time.Since(proxyCache.at) < 5*time.Minute {
		return proxyCache.val
	}
	v := findProxy(u)
	proxyCache.key, proxyCache.at, proxyCache.val = target, time.Now(), v
	return v
}

func resetProxyCache() {
	proxyCache.Lock()
	proxyCache.key = ""
	proxyCache.Unlock()
}

func findProxy(u *url.URL) ProxyInfo {
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() || host == "localhost" {
		return ProxyInfo{}
	}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		if v := os.Getenv(k); v != "" {
			if !strings.Contains(v, "://") {
				v = "http://" + v
			}
			if pu, err := url.Parse(v); err == nil && pu.Host != "" {
				if np := os.Getenv("NO_PROXY"); np != "" && bypassed(host, strings.ReplaceAll(np, ".", "*.")+";"+np) {
					return ProxyInfo{}
				}
				addr := pu.Host
				if pu.Port() == "" {
					addr += ":80"
				}
				return ProxyInfo{Addr: addr, Source: "переменная " + k, User: pu.User}
			}
		}
	}
	var ie ieProxyConfig
	if r, _, _ := procWinHttpGetIEProxyConfig.Call(uintptr(unsafe.Pointer(&ie))); r != 0 {
		auto := takeStr(ie.AutoConfigURL)
		static := takeStr(ie.Proxy)
		bypass := takeStr(ie.ProxyBypass)
		if auto != "" || ie.AutoDetect != 0 {
			type res struct {
				p   string
				err error
			}
			ch := make(chan res, 1)
			go func() { p, err := pacProxy(u.String(), ie, auto); ch <- res{p, err} }()
			select {
			case r := <-ch:
				if r.err == nil && r.p != "" {
					src := "автонастройка WPAD"
					if auto != "" {
						src = "сценарий " + auto
					}
					return ProxyInfo{Addr: r.p, Source: src}
				}
				if r.err == nil && auto != "" {
					return ProxyInfo{} // the script says DIRECT
				}
			case <-time.After(8 * time.Second):
			}
		}
		if static != "" && !bypassed(host, bypass) {
			if p := pickProxy(static); p != "" {
				return ProxyInfo{Addr: p, Source: "настройки Windows"}
			}
		}
	}
	var pi proxyInfo
	if r, _, _ := procWinHttpGetDefaultProxy.Call(uintptr(unsafe.Pointer(&pi))); r != 0 {
		list, bypass := takeStr(pi.Proxy), takeStr(pi.ProxyBypass)
		if pi.AccessType == 3 && list != "" && !bypassed(host, bypass) {
			return ProxyInfo{Addr: pickProxy(list), Source: "netsh winhttp"}
		}
	}
	return ProxyInfo{}
}

// ---- dialing the gateway ----

var (
	errTLSIntercept = errors.New("tls intercepted")
	errTLSClock     = errors.New("certificate not valid at the local time")
)

// dialRaw opens TCP to host:port, through the proxy with CONNECT when there is one.
func dialRaw(ctx context.Context, host, port string, px ProxyInfo) (net.Conn, error) {
	d := net.Dialer{Timeout: 12 * time.Second, KeepAlive: 30 * time.Second}
	if px.Addr == "" {
		return d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	}
	c, err := d.DialContext(ctx, "tcp", px.Addr)
	if err != nil {
		return nil, fmt.Errorf("proxy %s: %w", px.Addr, err)
	}
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	target := net.JoinHostPort(host, port)
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nUser-Agent: mcpdesk/" + version + "\r\n"
	if px.User != nil {
		pw, _ := px.User.Password()
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(px.User.Username()+":"+pw)) + "\r\n"
	}
	if _, err := c.Write([]byte(req + "\r\n")); err != nil {
		c.Close()
		return nil, fmt.Errorf("proxy %s: %w", px.Addr, err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("proxy %s: %w", px.Addr, err)
	}
	if resp.StatusCode != 200 {
		c.Close()
		if resp.StatusCode == 407 {
			return nil, fmt.Errorf("proxy %s requires authentication (407)", px.Addr)
		}
		return nil, fmt.Errorf("proxy %s refused the connection: %s", px.Addr, resp.Status)
	}
	if br.Buffered() > 0 {
		c.Close()
		return nil, fmt.Errorf("proxy %s: unexpected data", px.Addr)
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func (c *DeskConf) tlsConfig() *tls.Config {
	cfg := &tls.Config{ServerName: c.host, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12}
	if len(c.TLSPin) > 0 {
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			// only certificates of a chain that Windows verified count: the peer may send any others along
			for _, chain := range cs.VerifiedChains {
				for _, cert := range chain {
					h := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
					for _, p := range c.TLSPin {
						if p == hex.EncodeToString(h[:]) {
							return nil
						}
					}
				}
			}
			return errors.New("certificate key does not match the pinned key")
		}
	}
	return cfg
}

// dialGateway opens a WebSocket to the gateway (TLS unless the URL is a loopback http URL).
func (c *DeskConf) dialGateway(ctx context.Context, path string, hdr map[string]string) (*wsConn, error) {
	px := systemProxy(c.URL)
	raw, err := dialRaw(ctx, c.host, c.port, px)
	if err != nil {
		return nil, err
	}
	var conn net.Conn = raw
	if c.tls {
		tc := tls.Client(raw, c.tlsConfig())
		hctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		err := tc.HandshakeContext(hctx)
		cancel()
		if err != nil {
			raw.Close()
			var ua x509.UnknownAuthorityError
			var inv x509.CertificateInvalidError
			if errors.As(err, &inv) && inv.Reason == x509.Expired {
				return nil, fmt.Errorf("%w: %v", errTLSClock, err)
			}
			if errors.As(err, &ua) || errors.As(err, &inv) || strings.Contains(err.Error(), "pinned") {
				return nil, fmt.Errorf("%w: %v", errTLSIntercept, err)
			}
			return nil, err
		}
		conn = tc
	}
	hostHdr := c.host
	if (c.tls && c.port != "443") || (!c.tls && c.port != "80") {
		hostHdr = net.JoinHostPort(c.host, c.port)
	}
	if hdr == nil {
		hdr = map[string]string{}
	}
	hdr["User-Agent"] = "mcpdesk/" + version
	ws, err := wsClient(conn, hostHdr, path, hdr)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return ws, nil
}

// httpClient for the diagnostics: same proxy as the agent.
func diagHTTPClient(timeout time.Duration) *http.Client {
	tr := &http.Transport{
		Proxy: func(r *http.Request) (*url.URL, error) {
			p := systemProxy(r.URL.Scheme + "://" + r.URL.Host)
			if p.Addr == "" {
				return nil, nil
			}
			return &url.URL{Scheme: "http", Host: p.Addr, User: p.User}, nil
		},
		TLSHandshakeTimeout: timeout,
		DisableKeepAlives:   true,
	}
	return &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
