package main

import (
	"context"
	"net"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

// In the trusted network failed logins lock only the address they come from.
func TestTrustedLoginLockPerIP(t *testing.T) {
	salt := []byte("0123456789abcdef")
	h, _ := hashPass("right-passphrase", salt, 1000)
	_, home, _ := net.ParseCIDR("10.0.0.0/8")
	a := &App{cfg: &Config{}, auth: &AuthFile{Salt: "30313233343536373839616263646566", Hash: h, Iter: 1000}, ipl: newIPLimiter(),
		lim: newLimiter(), trustedNets: []*net.IPNet{home}, vsem: make(chan struct{}, 4)}
	var err error
	if a.audit, err = openAudit(filepath.Join(t.TempDir(), "audit.log")); err != nil {
		t.Fatal(err)
	}
	defer a.audit.f.Close()
	try := func(ip, pass string) int {
		r := httptest.NewRequest("POST", "/ui/api/login", nil)
		r.RemoteAddr = ip + ":5555"
		code, _ := a.checkLogin(context.Background(), r, pass, "", "", true)
		return code
	}
	if c := try("10.0.0.5", "right-passphrase"); c != 0 {
		t.Fatalf("good login: %d", c)
	}
	for i := 0; i < 5; i++ {
		if c := try("10.0.0.9", "wrong"); c != 401 {
			t.Fatalf("attempt %d: %d", i, c)
		}
	}
	if c := try("10.0.0.9", "right-passphrase"); c != 429 {
		t.Fatalf("locked address let in: %d", c)
	}
	if c := try("10.0.0.5", "right-passphrase"); c != 0 {
		t.Fatalf("another home address is locked too: %d", c)
	}
}
