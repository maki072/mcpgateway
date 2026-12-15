package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"image/jpeg"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "-F" { // the test binary also plays ssh and the device (devshell_login_test.go)
		os.Exit(fakeSSH(os.Args[1:]))
	}
	if code, ok := runHelper(os.Args[1:]); ok { // the test binary doubles as ssh's ProxyCommand and SSH_ASKPASS
		os.Exit(code)
	}
	os.Exit(m.Run())
}

func sshStr(b []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
}

func TestDeskSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	wire := append(sshStr([]byte("ssh-ed25519")), sshStr(pub)...)
	line := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(wire) + " comment"
	pk, key, err := parseEd25519(line)
	if err != nil || !strings.HasPrefix(key, "ssh-ed25519 AAAA") || strings.Contains(key, "comment") {
		t.Fatalf("parse: %v %q", err, key)
	}
	msg := []byte("mcpdesk-link\x00nonce")
	sig := base64.StdEncoding.EncodeToString(append(sshStr([]byte("ssh-ed25519")), sshStr(ed25519.Sign(priv, msg))...))
	if !verifySSHSig(pk, msg, sig) {
		t.Fatal("valid signature refused")
	}
	if verifySSHSig(pk, []byte("mcpdesk-link\x00other"), sig) {
		t.Fatal("signature over another nonce accepted")
	}
	if _, _, err := parseEd25519("ssh-rsa AAAAB3NzaC1yc2E="); err == nil {
		t.Fatal("rsa accepted")
	}
}

func TestDeskWebSocket(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := wsUpgrade(w, r)
		if err != nil {
			return
		}
		defer c.Close()
		io.Copy(c, c) // echo
	}))
	defer srv.Close()
	nc, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := wsClient(nc, "x", "/", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	big := strings.Repeat("0123456789", 20000) // several frames, 16- and 64-bit lengths
	go c.Write([]byte(big))
	got := make([]byte, len(big))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != big {
		t.Fatalf("echo mismatch: %v", err)
	}
	if err := c.Ping(); err != nil {
		t.Fatal(err)
	}
}

func TestDeskHostName(t *testing.T) {
	for _, s := range []string{"48213", "pc-48213", "pc48213", " 48 213 "} {
		if id, err := parseDeskID(s); err != nil || id != 48213 {
			t.Errorf("%q: %v %d", s, err, id)
		}
	}
	for _, s := range []string{"1234", "123456", "pc-0001x"} {
		if _, err := parseDeskID(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

// TestDeskE2E runs the real agent against an in-process gateway and drives it through ssh (Windows, MCPDESK_E2E=1).
func TestDeskE2E(t *testing.T) {
	if runtime.GOOS != "windows" || os.Getenv("MCPDESK_E2E") != "1" {
		t.Skip("set MCPDESK_E2E=1 on Windows (needs Git for Windows ssh and Go)")
	}
	T, _ := os.MkdirTemp("", "mcpdesk-e2e-")
	defer os.RemoveAll(T)
	gitBin := `C:\Program Files\Git\usr\bin`
	run := func(name string, args ...string) {
		out, err := exec.Command(name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
	}
	agent := filepath.Join(T, "agent.exe")
	build := exec.Command("go", "build", "-o", agent, ".")
	build.Dir = "../winagent"
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build agent: %v: %s", err, out)
	}
	for _, k := range []string{"ro", "rw"} {
		run(filepath.Join(gitBin, "ssh-keygen.exe"), "-q", "-t", "ed25519", "-N", "", "-C", "desk_"+k, "-f", filepath.Join(T, "desk_"+k))
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	url := "http://" + ln.Addr().String()
	cfg := &Config{PublicURL: url, StateFile: filepath.Join(T, "state.json"), TmpDir: filepath.Join(T, "tmp"), KnownHosts: filepath.Join(T, "kh"),
		SSHBin: filepath.Join(gitBin, "ssh.exe"), SCPBin: filepath.Join(gitBin, "scp.exe"), Hosts: map[string]HostCfg{},
		Desk: &DeskCfg{Binary: agent, ROKey: filepath.Join(T, "desk_ro"), RWKey: filepath.Join(T, "desk_rw"), Name: "test-gw"}}
	if err := cfg.deskDefaults(); err != nil {
		t.Fatal(err)
	}
	a := &App{cfg: cfg, started: time.Now()}
	if a.audit, err = openAudit(filepath.Join(T, "audit.log")); err != nil {
		t.Fatal(err)
	}
	kb, err := openKBStore(filepath.Join(T, "kb.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer kb.Close()
	if a.fsys, err = openFS(kb, cfg.TmpDir); err != nil {
		t.Fatal(err)
	}
	if a.desk, err = newDeskHub(a); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := a.desk.serveSocket(ctx); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	a.desk.routes(mux)
	a.sess = newUISessions()
	tok, _ := a.sess.create("")
	viewSignOut = func() { a.sess.drop(tok) }
	mux.HandleFunc("/test/view", func(w http.ResponseWriter, r *http.Request) {
		r.AddCookie(&http.Cookie{Name: uiCookie, Value: tok})
		a.uiView(w, r)
	})
	go http.Serve(ln, mux)

	// the page and the download carry the configuration
	resp, err := http.Get(url + "/")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(page), "test-gw") || !strings.Contains(string(page), "/dl/mcp016desk.exe") {
		t.Fatalf("page: %s", page)
	}
	resp, err = http.Get(url + "/dl/mcp016desk.exe")
	if err != nil {
		t.Fatal(err)
	}
	exe, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	resp, err = http.Get(url + "/dl/help.exe")
	if err != nil {
		t.Fatal(err)
	}
	qexe, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(qexe[len(qexe)-300:]), `"hide":true`) || strings.Contains(string(exe[len(exe)-300:]), `"hide":true`) {
		t.Fatal("quiet build must carry hide=true, normal one not")
	}
	if string(exe[len(exe)-8:]) != "MCPDESK1" {
		t.Fatal("download has no configuration trailer")
	}
	desk := filepath.Join(T, "mcp016desk.exe")
	if err := os.WriteFile(desk, exe, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(desk, "desk", "-headless", "-data", filepath.Join(T, "agentdata"))
	out, _ := cmd.StdoutPipe()
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			t.Log("agent: " + sc.Text())
		}
	}()
	var id int
	for i := 0; i < 100 && id == 0; i++ {
		time.Sleep(200 * time.Millisecond)
		a.desk.mu.Lock()
		for k := range a.desk.live {
			id = k
		}
		a.desk.mu.Unlock()
	}
	if id == 0 {
		t.Fatal("agent did not connect")
	}
	host := fmt.Sprintf("pc-%05d", id)
	t.Logf("agent online as %s", host)
	a.desk.mu.Lock()
	hw := a.desk.agents[id].HW
	a.desk.mu.Unlock()
	if hw == nil || hw.CPU == "" || hw.RAMMB == 0 || len(hw.Disks) == 0 {
		t.Fatalf("no hardware summary from the agent: %+v", hw)
	}

	rd := func(op string, x rdArgs) string {
		x.ID = host
		s, _, err := a.rdRun(context.Background(), op, x)
		if err != nil {
			t.Fatalf("rd %s: %v", op, err)
		}
		return s
	}
	if s := rd("list", rdArgs{}); !strings.Contains(s, host) || !strings.Contains(s, "online") {
		t.Fatalf("list: %s", s)
	}
	if s := rd("status", rdArgs{}); !strings.Contains(s, "mcp016desk") {
		t.Fatalf("status: %s", s)
	}
	exec1 := func(x execArgs) string {
		x.Host = host
		s, err := a.sshExec(context.Background(), x)
		if err != nil {
			t.Fatalf("exec %q: %v", x.Command, err)
		}
		return s
	}
	if s := exec1(execArgs{Command: "Get-Date -Format yyyy", Mode: "read"}); !strings.Contains(s, "exit 0") || !strings.Contains(s, time.Now().Format("2006")) {
		t.Fatalf("read exec: %s", s)
	}
	if s := exec1(execArgs{Command: "Stop-Service Spooler", Mode: "read"}); !strings.Contains(s, "denied") {
		t.Fatalf("read mode allowed a change: %s", s)
	}
	f := filepath.Join(T, "file.txt")
	os.WriteFile(f, []byte("old"), 0o644)
	s := exec1(execArgs{Command: "Set-Content -Path '" + f + "' -Value new", Mode: "write", Reason: "e2e test write", BackupNote: "agent keeps a backup"})
	if !strings.Contains(s, "exit 0") || !strings.Contains(s, "backup") {
		t.Fatalf("write exec: %s", s)
	}
	if b, _ := os.ReadFile(f); !strings.HasPrefix(string(b), "new") {
		t.Fatalf("file not written: %q", b)
	}
	if s := exec1(execArgs{Command: "Restart-Service Spooler", Mode: "write", Reason: "e2e test disruptive", BackupNote: "nothing to back up"}); !strings.Contains(s, "disruptive") {
		t.Fatalf("disruptive command ran without allow_disruptive: %s", s)
	}
	if s := rd("screens", rdArgs{}); !strings.Contains(s, "all:") {
		t.Fatalf("screens: %s", s)
	}
	if s, lf, err := a.rdRun(context.Background(), "screenshot", rdArgs{ID: host, MaxWidth: 800}); err != nil || lf["_image"] == nil {
		t.Fatalf("screenshot: %v %s", err, s)
	} else {
		t.Log(strings.SplitN(s, "\n", 2)[0])
		raw, _ := base64.StdEncoding.DecodeString(lf["_image"].(map[string]string)["data"])
		img, err := jpeg.Decode(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		var sum, n uint64
		for y := 0; y < img.Bounds().Dy(); y += 7 {
			for x := 0; x < img.Bounds().Dx(); x += 7 {
				r, g, b, _ := img.At(x, y).RGBA()
				sum += uint64(r+g+b) / 3
				n++
			}
		}
		if sum/n < 256 { // all black: not a capture of the real screen
			t.Fatalf("screenshot is black (mean %d)", sum/n)
		}
	}
	// zoom into the top-left quarter of that 800 px picture: native pixels, so it is wider than the 200 px it covered
	if s, lf, err := a.rdRun(context.Background(), "screenshot", rdArgs{ID: host, Region: []float64{0, 0, 200, 150}}); err != nil || lf["_image"] == nil || !strings.Contains(s, "zoom:") {
		t.Fatalf("zoom: %v %s", err, s)
	} else {
		raw, _ := base64.StdEncoding.DecodeString(lf["_image"].(map[string]string)["data"])
		cfg, err := jpeg.DecodeConfig(bytes.NewReader(raw))
		if err != nil || cfg.Width <= 200 {
			t.Fatalf("zoom is not sharper: %v %+v", err, cfg)
		}
		t.Log(strings.SplitN(s, "\n", 2)[0])
	}
	if s := rd("diag", rdArgs{}); !strings.Contains(s, "diagnostics") {
		t.Fatalf("diag: %s", s)
	}
	// a live screen session through the gateway, the agent and the real module stays up
	defer func() { // runs before the temp dir goes
		if t.Failed() {
			b, _ := os.ReadFile(filepath.Join(T, "agentdata", "audit.log"))
			for _, l := range strings.Split(string(b), "\n") {
				if strings.Contains(l, "stderr") {
					t.Log(l)
				}
			}
		}
	}()
	view := filepath.Join(T, "view.exe")
	vb := exec.Command("go", "build", "-o", view, "./view")
	vb.Dir = "../winagent"
	if out, err := vb.CombinedOutput(); err != nil {
		t.Fatalf("build view: %v: %s", err, out)
	}
	cfg.Desk.ViewBinary = view
	viewE2E(t, ln.Addr().String(), id)

	// a second copy with the same identity (what "elevate" starts) takes the id over
	a.desk.mu.Lock()
	first := a.desk.live[id]
	a.desk.mu.Unlock()
	cmd2 := exec.Command(desk, "desk", "-headless", "-takeover", "-data", filepath.Join(T, "agentdata"))
	if err := cmd2.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd2.Process.Kill()
	took := false
	for i := 0; i < 50 && !took; i++ {
		time.Sleep(200 * time.Millisecond)
		a.desk.mu.Lock()
		cur := a.desk.live[id]
		a.desk.mu.Unlock()
		took = cur != nil && cur != first
	}
	if !took {
		t.Fatal("second copy did not take over the id")
	}
	if s := rd("status", rdArgs{}); !strings.Contains(s, "id "+host[3:]) {
		t.Fatalf("status after takeover: %s", s)
	}
	if s := rd("forget", rdArgs{}); !strings.Contains(s, "forgotten") {
		t.Fatalf("forget: %s", s)
	}
	time.Sleep(3 * time.Second)
	a.desk.mu.Lock()
	n := len(a.desk.live)
	a.desk.mu.Unlock()
	if n != 0 {
		t.Fatal("forgotten agent still online")
	}
}

var viewSignOut func() // ends the web session viewE2E runs in

// viewE2E opens /test/view like the viewer page does, acknowledges pictures, pings, and expects the session
// to last (it once ended after ~2 s on a real PC).
func viewE2E(t *testing.T, addr string, id int) {
	nc, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	ws, err := wsClient(nc, addr, fmt.Sprintf("/test/view?id=%05d", id), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	send := func(typ byte, p []byte) {
		b := binary.LittleEndian.AppendUint32(nil, uint32(1+len(p)))
		b = append(b, typ)
		if _, err := ws.Write(append(b, p...)); err != nil {
			t.Errorf("send: %v", err)
		}
	}
	start := time.Now()
	counts := map[byte]int{}
	var lastInfo string
	_ = ws.SetReadDeadline(time.Now().Add(12 * time.Second))
	go func() {
		for i := 0; i < 5; i++ {
			time.Sleep(2 * time.Second)
			send(0x13, []byte(fmt.Sprintf(`{"ping":%d}`, time.Now().UnixMilli())))
		}
	}()
	hdr := make([]byte, 5)
	for {
		if _, err := io.ReadFull(ws, hdr); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				break // still open after 12 s: good
			}
			t.Fatalf("view session ended after %v: %v (got %v, last info %s)", time.Since(start).Round(time.Millisecond), err, counts, lastInfo)
		}
		p := make([]byte, binary.LittleEndian.Uint32(hdr)-1)
		if _, err := io.ReadFull(ws, p); err != nil {
			t.Fatalf("view read: %v", err)
		}
		counts[hdr[4]]++
		switch hdr[4] {
		case 0x02:
			send(0x14, p[6:10])
		case 0x03:
			send(0x14, p[0:4])
		case 0x06:
			lastInfo = string(p)
		}
	}
	if counts[0x01] != 1 || counts[0x02]+counts[0x03] == 0 {
		t.Fatalf("no hello or picture: %v %s", counts, lastInfo)
	}
	t.Logf("view session: %v", counts)
	viewSignOut()
	_ = nc.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.Copy(io.Discard, ws); err != nil {
		t.Fatalf("the screen stays open after the operator signed out: %v", err)
	}
}
