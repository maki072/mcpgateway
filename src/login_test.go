package main

import (
	"bufio"
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestFindLoginForm(t *testing.T) {
	page := `<html><form action="/search"><input name="q"></form>
<form method="post" action="/auth/do?x=1&amp;y=2">
<input type="hidden" name="csrf" value="tok&amp;1">
<input type="text" name="login"><input type='password' name='pw'>
<input type="checkbox" name="remember" value="1">
<input type="submit" name="go" value="Войти"></form>`
	f := findLoginForm(page)
	if f == nil || f.action != "/auth/do?x=1&y=2" || f.method != "POST" || f.user != "login" || f.pass != "pw" {
		t.Fatalf("form = %+v", f)
	}
	if f.fields.Get("csrf") != "tok&1" || f.fields.Get("go") != "Войти" || f.fields.Has("remember") || f.fields.Has("q") {
		t.Fatalf("fields = %v", f.fields)
	}
	if findLoginForm(`<form><input name="q"></form>`) != nil {
		t.Fatal("a form without a password field is not a login form")
	}
	// inputs outside any form (JS pages)
	if f := findLoginForm(`<div><input id=u name=user><input type=password name=pass></div>`); f == nil || f.user != "user" || f.pass != "pass" || f.action != "" {
		t.Fatalf("formless = %+v", f)
	}
}

func TestJSONPath(t *testing.T) {
	doc := []byte(`{"data":{"token":"abc","list":[{"id":7}]},"n":1.5}`)
	for p, want := range map[string]string{"data.token": "abc", "data.list.0.id": "7", "n": "1.5", "data.x": "", "data.list.3.id": "", "data": ""} {
		if got := jsonPath(doc, p); got != want {
			t.Errorf("%s = %q, want %q", p, got, want)
		}
	}
}

func TestDigestRFC2617(t *testing.T) {
	c := parseDigest(`Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41"`)
	if c == nil || c.realm != "testrealm@host.com" || c.qop != "auth,auth-int" || c.opaque == "" {
		t.Fatalf("challenge = %+v", c)
	}
	d := &devLogin{dlInfo: dlInfo{User: "Mufasa"}, pass: "Circle Of Life", dg: c}
	h := d.digestHeader("GET", "/dir/index.html")
	cn := regexp.MustCompile(`cnonce="([^"]+)"`).FindStringSubmatch(h)[1]
	md := func(s string) string { x := md5.Sum([]byte(s)); return hex.EncodeToString(x[:]) }
	want := md(md("Mufasa:testrealm@host.com:Circle Of Life") + ":" + c.nonce + ":00000001:" + cn + ":auth:" + md("GET:/dir/index.html"))
	if !strings.Contains(h, `response="`+want+`"`) || !strings.Contains(h, "nc=00000001") || !strings.Contains(h, `opaque="5ccc069c403ebaf9f0171e9517f40e41"`) {
		t.Fatalf("header = %s", h)
	}
	if parseDigest(`Basic realm="x"`) != nil {
		t.Fatal("basic is not digest")
	}
}

func TestDLHelpers(t *testing.T) {
	if !dlOTPPrompt("Verification code: ") || !dlOTPPrompt("Одноразовый код:") || dlOTPPrompt("admin@10.0.0.1's password: ") {
		t.Fatal("otp prompt detection")
	}
	if got := dlStripPty("Password: \r\nroot\r\nok\r\n"); got != "root\nok\n" {
		t.Fatalf("strip = %q", got)
	}
	if got := dlStripPty("no prompt\r\n"); got != "no prompt\n" {
		t.Fatalf("strip = %q", got)
	}
	s := dlSudo("echo 'a'")
	if !strings.HasSuffix(s, `sudo -n -- sh -c 'echo '\''a'\'''`) || !strings.HasPrefix(s, "IFS= read -r p;") {
		t.Fatalf("sudo = %s", s)
	}
	d := &devLogin{pass: "S3cret!pw", elev: "R00tpw"}
	if got := d.mask("x S3cret!pw y R00tpw"); got != "x *** y ***" {
		t.Fatalf("mask = %q", got)
	}
}

func TestAskpassSocket(t *testing.T) {
	dir := t.TempDir()
	ap, err := newAskpass(filepath.Join(dir, "a"), func(p string) (string, bool) {
		if dlOTPPrompt(p) {
			return "123456", true
		}
		if strings.Contains(p, "yes/no") {
			return "", false
		}
		return "pw", true
	})
	if err != nil {
		t.Skip("unix sockets unavailable:", err)
	}
	defer ap.close()
	ask := func(prompt string) string {
		c, err := net.Dial("unix", ap.path)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "%s\n", prompt)
		b, _ := io.ReadAll(bufio.NewReader(c))
		return string(b)
	}
	if a := ask("user@h's password:"); a != "+pw" {
		t.Fatalf("password answer %q", a)
	}
	if a := ask("Verification code:"); a != "+123456" {
		t.Fatalf("otp answer %q", a)
	}
	if a := ask("Are you sure (yes/no)?"); a != "" {
		t.Fatalf("refusal answer %q", a)
	}
	// the binary itself as ssh runs it: SSH_ASKPASS=<mcpgw> "<prompt>"
	run := func(prompt string) (string, error) {
		cmd := exec.Command(os.Args[0], prompt)
		cmd.Env = append(os.Environ(), "MCPGW_ASKPASS="+ap.path)
		out, err := cmd.Output()
		return string(out), err
	}
	if out, err := run("Password:"); err != nil || out != "pw\n" {
		t.Fatalf("helper: %q %v", out, err)
	}
	if out, err := run("Are you sure (yes/no)?"); err == nil {
		t.Fatalf("helper answered a refused prompt: %q", out)
	}
}

// devServer is a device with every kind of web login.
func devServer(t *testing.T) *httptest.Server {
	mux := http.NewServeMux()
	authed := func(r *http.Request) bool { c, err := r.Cookie("sid"); return err == nil && c.Value == "ok" }
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			http.SetCookie(w, &http.Cookie{Name: "pre", Value: "1"})
			io.WriteString(w, `<form method=post action="/login"><input type=hidden name=csrf value=T1><input name=u><input type=password name=p></form>`)
			return
		}
		r.ParseForm()
		if c, _ := r.Cookie("pre"); c == nil || r.Form.Get("csrf") != "T1" || r.Form.Get("u") != "admin" || r.Form.Get("p") != "S3cret!pw" {
			io.WriteString(w, `<form><input type=password name=p></form>`)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "ok"})
		http.Redirect(w, r, "/home", http.StatusFound)
	})
	mux.HandleFunc("/home", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			w.WriteHeader(401)
			return
		}
		io.WriteString(w, "welcome; your password is S3cret!pw")
	})
	mux.HandleFunc("/basic", func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "admin" || p != "S3cret!pw" {
			w.WriteHeader(401)
			return
		}
		io.WriteString(w, "basic ok")
	})
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		var x map[string]string
		json.NewDecoder(r.Body).Decode(&x)
		if x["user"] != "admin" || x["pass"] != "S3cret!pw" {
			w.WriteHeader(403)
			return
		}
		io.WriteString(w, `{"data":{"token":"TKN-42"}}`)
	})
	mux.HandleFunc("/api/me", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer TKN-42" {
			w.WriteHeader(401)
			return
		}
		io.WriteString(w, "me=admin")
	})
	mux.HandleFunc("/digest", func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		if !strings.HasPrefix(h, "Digest ") {
			w.Header().Set("WWW-Authenticate", `Digest realm="dev", qop="auth", nonce="n0nce", algorithm=MD5`)
			w.WriteHeader(401)
			return
		}
		get := func(k string) string {
			m := regexp.MustCompile(k + `="?([^",]+)"?`).FindStringSubmatch(h)
			if m == nil {
				return ""
			}
			return m[1]
		}
		md := func(s string) string { x := md5.Sum([]byte(s)); return hex.EncodeToString(x[:]) }
		want := md(md("admin:dev:S3cret!pw") + ":n0nce:" + get("nc") + ":" + get("cnonce") + ":auth:" + md(r.Method+":"+get("uri")))
		if get("response") != want {
			w.Header().Set("WWW-Authenticate", `Digest realm="dev", qop="auth", nonce="n0nce"`)
			w.WriteHeader(401)
			return
		}
		io.WriteString(w, "digest ok")
	})
	return httptest.NewServer(mux)
}

func TestWebLogins(t *testing.T) {
	srv := devServer(t)
	defer srv.Close()
	dlTestDial = (&net.Dialer{}).DialContext
	defer func() { dlTestDial = nil }()
	a := &App{cfg: &Config{LoginURL: "https://gw.example"}}
	ctx := context.Background()
	idRe := regexp.MustCompile(`login (L\S+) requested`)
	request := func(x loginArgs) string {
		x.Op, x.Kind, x.Reason = "request", "web", "check the device status page"
		s, err := a.dlRequest(ctx, x)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(s, "https://gw.example/ui/#logins") {
			t.Fatalf("no link: %s", s)
		}
		return idRe.FindStringSubmatch(s)[1]
	}
	get := func(id, path string) string {
		s, err := a.dlHTTP(ctx, loginArgs{ID: id, URL: path, FollowRedirects: true})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	// form: hidden CSRF field and pre-login cookie carried over, wrong password refused, secret masked
	id := request(loginArgs{Target: srv.URL + "/", Auth: "form", LoginURL: "/login", User: "admin"})
	if _, err := a.dlApprove(id, "", "wrong", "", ""); err == nil {
		t.Fatal("wrong password accepted")
	}
	if _, err := a.dlApprove(id, "", "S3cret!pw", "", ""); err != nil {
		t.Fatal(err)
	}
	if s := get(id, "/home"); !strings.Contains(s, "200 OK") || strings.Contains(s, "S3cret") || !strings.Contains(s, "password is ***") {
		t.Fatalf("form session: %s", s)
	}
	if _, err := a.dlHTTP(ctx, loginArgs{ID: id, URL: "http://other.example/home"}); err == nil {
		t.Fatal("request to another origin allowed")
	}
	if _, err := a.dlHTTP(ctx, loginArgs{ID: id, URL: "/home", Method: "POST"}); err == nil {
		t.Fatal("POST without mode=write allowed")
	}
	if _, err := a.dlHTTP(ctx, loginArgs{ID: id, URL: "/home", Headers: map[string]string{"Cookie": "x=1"}}); err == nil {
		t.Fatal("caller-supplied credentials header allowed")
	}

	// basic
	id = request(loginArgs{Target: srv.URL + "/basic", Auth: "basic", User: "admin"})
	if _, err := a.dlApprove(id, "", "nope", "", ""); err == nil {
		t.Fatal("basic: wrong password accepted")
	}
	if _, err := a.dlApprove(id, "", "S3cret!pw", "", ""); err != nil {
		t.Fatal(err)
	}
	if s := get(id, "/basic"); !strings.Contains(s, "basic ok") {
		t.Fatalf("basic: %s", s)
	}

	// digest
	id = request(loginArgs{Target: srv.URL + "/digest", Auth: "digest", User: "admin"})
	if _, err := a.dlApprove(id, "", "S3cret!pw", "", ""); err != nil {
		t.Fatal(err)
	}
	if s := get(id, "/digest"); !strings.Contains(s, "digest ok") {
		t.Fatalf("digest: %s", s)
	}

	// json with a token from the answer; the user can correct the login name on the page
	id = request(loginArgs{Target: srv.URL + "/", Auth: "json", LoginURL: "/api/login", User: "root", UserField: "user", PassField: "pass", TokenPath: "data.token"})
	if _, err := a.dlApprove(id, "admin", "S3cret!pw", "", ""); err != nil {
		t.Fatal(err)
	}
	if s := get(id, "/api/me"); !strings.Contains(s, "me=admin") {
		t.Fatalf("json: %s", s)
	}
	if st, _ := a.dlStatus(ctx, id, 0); !strings.Contains(st, "active") || !strings.Contains(st, "admin") {
		t.Fatalf("status: %s", st)
	}

	// close wipes the secrets
	if _, err := a.dlEnd(id, "closed"); err != nil {
		t.Fatal(err)
	}
	d, _ := devLogins.get(id)
	if d.pass != "" || d.token != "" || d.jar != nil {
		t.Fatal("secrets kept after close")
	}
	if _, err := a.dlHTTP(ctx, loginArgs{ID: id, URL: "/api/me"}); err == nil {
		t.Fatal("closed login still works")
	}
	if _, err := a.dlApprove(id, "", "S3cret!pw", "", ""); err == nil {
		t.Fatal("closed login approved again")
	}
}

func TestLoginRequestChecks(t *testing.T) {
	a := &App{cfg: &Config{LoginURL: "https://gw"}}
	ctx := context.Background()
	bad := []loginArgs{
		{Kind: "web", Target: "http://10.0.0.1/", Auth: "basic", User: "u", Reason: "short"},
		{Kind: "web", Target: "ftp://10.0.0.1/", Auth: "basic", User: "u", Reason: "long enough reason"},
		{Kind: "web", Target: "http://10.0.0.1/", Auth: "basic", Reason: "long enough reason"},
		{Kind: "web", Target: "http://10.0.0.1/", Auth: "magic", User: "u", Reason: "long enough reason"},
		{Kind: "web", Target: "http://10.0.0.1/", Auth: "form", LoginURL: "http://evil.example/login", User: "u", Reason: "long enough reason"},
		{Kind: "web", Target: "http://10.0.0.1/", Auth: "header", Reason: "long enough reason"},
		{Kind: "ssh", Target: "10.0.0.1", Reason: "long enough reason"},
		{Kind: "ssh", Target: "10.0.0.1", User: "u;rm", Reason: "long enough reason"},
		{Kind: "ssh", Target: "10.0.0.1", User: "u", Elevate: "doas", Reason: "long enough reason"},
		{Kind: "ssh", Target: "127.0.0.1:22", User: "u", Reason: "long enough reason"},
		{Kind: "telnet", Target: "10.0.0.1", User: "u", Reason: "long enough reason"},
	}
	for i, x := range bad {
		if _, err := a.dlRequest(ctx, x); err == nil {
			t.Errorf("case %d accepted: %+v", i, x)
		}
	}
	if _, err := a.dlRequest(ctx, loginArgs{Kind: "web", Target: "http://10.0.0.1/", Auth: "header", HeaderName: "X-API-Key", Reason: "long enough reason"}); err != nil {
		t.Errorf("header login refused: %v", err)
	}
}

func TestLoginToolListed(t *testing.T) {
	for _, tl := range tools() {
		if tl.Name == "login" {
			return
		}
	}
	t.Fatal("login tool missing")
}

func TestLoginVia(t *testing.T) {
	for _, c := range []struct {
		a, b string
		less bool
	}{{"0.2.5", "0.2.6", true}, {"0.2.10", "0.2.6", false}, {"0.2.6", "0.2.6", false}, {"", "0.2.6", true}} {
		if verLess(c.a, c.b) != c.less {
			t.Errorf("verLess(%q,%q)", c.a, c.b)
		}
	}
	for h, ok := range map[string]bool{"192.168.1.1": true, "router.lan": true, "fe80::1": true, "a;rm": false, "$(id)": false, "-oProxy": false, "a b": false} {
		if dlViaHostRe.MatchString(h) != ok {
			t.Errorf("dlViaHostRe %q", h)
		}
	}
	if m := deskOpenMsg("t", "10.0.0.1:22"); m["dial"] != "10.0.0.1:22" || len(deskOpenMsg("t", "")) != 2 {
		t.Error("deskOpenMsg")
	}
	a := &App{cfg: &Config{}}
	if _, err := a.dlRequest(context.Background(), loginArgs{Kind: "ssh", Target: "10.0.0.1", User: "u", Reason: "test via a PC", Via: "pc-12345"}); err == nil || !strings.Contains(err.Error(), "not enabled") {
		t.Errorf("via without desk: %v", err)
	}
}

func TestSSHErrorKeepsReason(t *testing.T) {
	got := dlSSHError("Warning: Permanently added 'x' (RSA) to the list of known hosts.\nmcpdesk: pc-41194: устройство не отвечает\nConnection closed by UNKNOWN port 65535\n").Error()
	if !strings.Contains(got, "устройство не отвечает") || !strings.Contains(got, "UNKNOWN port") || strings.Contains(got, "Permanently") {
		t.Errorf("got %q", got)
	}
}

// In a login through a PC ssh's ProxyCommand inherits MCPGW_ASKPASS; it must still be the pipe, not the askpass helper.
func TestDeskPipeWithAskpassEnv(t *testing.T) {
	cmd := exec.Command(os.Args[0], "desk-pipe")
	cmd.Env = append(os.Environ(), "MCPGW_ASKPASS=/nonexistent")
	out, _ := cmd.CombinedOutput()
	if !strings.Contains(string(out), "usage: mcpgw desk-pipe") {
		t.Errorf("desk-pipe was taken for askpass: %q", out)
	}
}
