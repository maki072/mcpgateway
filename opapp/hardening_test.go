//go:build windows

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"testing"
	"time"
)

func testSrv(t *testing.T) (*directSrv, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	d := &directSrv{byKey: map[string]string{}, waiting: map[string]chan net.Conn{}}
	d.cfg = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13}
	d.ln, _ = net.Listen("tcp", "127.0.0.1:0")
	go d.accept()
	t.Cleanup(func() { d.ln.Close() })
	return d, d.ln.Addr().String()
}

// no offer pending: strangers are dropped before any handshake, no goroutine is held
func TestAcceptDropsStrangersWhenIdle(t *testing.T) {
	_, addr := testSrv(t)
	base := runtime.NumGoroutine()
	var cs []net.Conn
	for i := 0; i < 500; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		cs = append(cs, c)
	}
	time.Sleep(500 * time.Millisecond)
	if n := runtime.NumGoroutine() - base; n > 20 { // the dialing side's own goroutines aside
		t.Fatalf("%d goroutines held for idle strangers", n)
	}
	cs[0].SetReadDeadline(time.Now().Add(time.Second))
	if _, err := cs[0].Read(make([]byte, 1)); err == nil {
		t.Fatal("a stranger was not closed")
	}
	for _, c := range cs {
		c.Close()
	}
}

// an offer is pending: handshakes in progress stay within maxPending
func TestAcceptCapsHandshakes(t *testing.T) {
	d, addr := testSrv(t)
	d.mu.Lock()
	d.waiting["tok"] = make(chan net.Conn, 1)
	d.mu.Unlock()
	base := runtime.NumGoroutine()
	var cs []net.Conn
	for i := 0; i < 500; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		cs = append(cs, c)
	}
	time.Sleep(500 * time.Millisecond)
	if n := runtime.NumGoroutine() - base; n > maxPending+20 {
		t.Fatalf("%d goroutines held, cap is %d", n, maxPending)
	}
	for _, c := range cs {
		c.Close()
	}
}

// a description whose controlURL points at another host, or a redirect, must not make this PC talk to it
func TestRogueIGDRefused(t *testing.T) {
	var mu sync.Mutex
	var hits []string
	victim := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.Method+" "+r.URL.Path)
		mu.Unlock()
	}))
	defer victim.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, victim.URL+"/via-redirect", http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	rogue := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<root><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>%s/internal-admin</controlURL></service></serviceList></device></root>`, victim.URL)
	}))
	defer rogue.Close()
	if _, _, err := igdControl(rogue.URL + "/desc.xml"); err == nil {
		t.Fatal("a control URL on another host was accepted")
	}
	u := &upnpMap{ctrl: redir.URL + "/x", svc: "urn:x:WANIPConnection:1"}
	_ = u.soap("AddPortMapping", "", nil)
	mu.Lock()
	defer mu.Unlock()
	if len(hits) != 0 {
		t.Fatalf("the victim was reached: %v", hits)
	}
}

func TestSameHost(t *testing.T) {
	r := net.ParseIP("192.168.1.1")
	for u, want := range map[string]bool{
		"http://192.168.1.1:5000/desc.xml": true,
		"http://192.168.1.7:5000/desc.xml": false, // another device than the one that answered
		"http://8.8.8.8/desc.xml":          false,
		"https://192.168.1.1/desc.xml":     false,
		"http://router.lan/desc.xml":       false,
	} {
		if got := sameHost(u, r); got != want {
			t.Errorf("sameHost(%q) = %v", u, got)
		}
	}
	if sameHost("http://8.8.8.8/", net.ParseIP("8.8.8.8")) {
		t.Error("a public responder was accepted")
	}
}

func TestPublicIP(t *testing.T) {
	for s, want := range map[string]bool{"203.0.113.9": true, "10.0.0.1": false, "100.64.1.2": false, "100.128.0.1": true, "169.254.1.1": false, "127.0.0.1": false} {
		if publicIP(net.ParseIP(s)) != want {
			t.Errorf("publicIP(%s) != %v", s, want)
		}
	}
}

// the mapping goes away even when the outside address never became known
func TestCloseRemovesMappingWithoutExternalIP(t *testing.T) {
	var mu sync.Mutex
	var acts []string
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		acts = append(acts, r.Header.Get("SOAPAction"))
		mu.Unlock()
	}))
	defer router.Close()
	u := newUpnp()
	u.ctrl, u.svc, u.port = router.URL, "urn:x:WANIPConnection:1", 47016
	_ = u.soap("AddPortMapping", "", nil)
	u.mapped = true // what open() records after a successful AddPortMapping
	u.close()
	u.close() // idempotent
	mu.Lock()
	defer mu.Unlock()
	if len(acts) != 2 || acts[1] != `"urn:x:WANIPConnection:1#DeletePortMapping"` {
		t.Fatalf("router saw %v", acts)
	}
}

func TestPageAllowed(t *testing.T) {
	gw := "https://gw.example.ru"
	for _, c := range []struct {
		uri, gateway string
		want         bool
	}{
		{"https://gw.example.ru/ui/", gw, true},
		{"https://gw.example.ru/ui/view?pc=1", gw, true},
		{"https://evil.example/ui/", gw, false},
		{"http://gw.example.ru/ui/", gw, false},
		{"about:blank", gw, false},
		{"about:blank", "", true},
		{"https://evil.example/", "", false},
	} {
		if got := pageAllowed(c.uri, c.gateway); got != c.want {
			t.Errorf("pageAllowed(%q, %q) = %v", c.uri, c.gateway, got)
		}
	}
}

func TestOriginHTTPSOnly(t *testing.T) {
	for u, want := range map[string]string{
		"https://gw.example.ru/ui/": "https://gw.example.ru",
		"http://gw.example.ru/":     "",
		"http://localhost:8080/ui/": "http://localhost:8080",
		"ftp://x/":                  "",
		"":                          "",
	} {
		if got := origin(u); got != want {
			t.Errorf("origin(%q) = %q, want %q", u, got, want)
		}
	}
}

func TestVirtualAdapter(t *testing.T) {
	for n, want := range map[string]bool{"vEthernet (Default Switch)": true, "VMware Network Adapter VMnet8": true, "Ethernet": false, "WireGuard-office": false, "Wi-Fi": false} {
		if virtualAdapter(n) != want {
			t.Errorf("virtualAdapter(%q) != %v", n, want)
		}
	}
}
