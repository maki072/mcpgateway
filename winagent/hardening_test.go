package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func mkCert(t *testing.T, cn string, ca bool, parent *x509.Certificate, pk *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	if !ca {
		tpl.DNSNames = []string{cn}
	}
	if parent == nil {
		parent, pk = tpl, k
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &k.PublicKey, pk)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, k
}

func pinHandshake(t *testing.T, chain [][]byte, key *ecdsa.PrivateKey, root *x509.Certificate, pin *x509.Certificate) error {
	h := sha256.Sum256(pin.RawSubjectPublicKeyInfo)
	c := &DeskConf{host: "gw.example", TLSPin: []string{hex.EncodeToString(h[:])}}
	cfg := c.tlsConfig()
	cfg.RootCAs = x509.NewCertPool()
	cfg.RootCAs.AddCert(root)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() {
		_ = tls.Server(b, &tls.Config{Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: key}}}).Handshake()
	}()
	_ = a.SetDeadline(time.Now().Add(5 * time.Second))
	return tls.Client(a, cfg).Handshake()
}

func TestTLSPinUsesVerifiedChain(t *testing.T) {
	ca, cak := mkCert(t, "real ca", true, nil, nil)
	leaf, lk := mkCert(t, "gw.example", false, ca, cak)
	if err := pinHandshake(t, [][]byte{leaf.Raw}, lk, ca, leaf); err != nil {
		t.Fatal("leaf pin:", err)
	}
	if err := pinHandshake(t, [][]byte{leaf.Raw}, lk, ca, ca); err != nil {
		t.Error("ca pin (root not sent):", err)
	}
	oca, ocak := mkCert(t, "inspection ca", true, nil, nil)
	oleaf, olk := mkCert(t, "gw.example", false, oca, ocak)
	if err := pinHandshake(t, [][]byte{oleaf.Raw, leaf.Raw}, olk, oca, leaf); err == nil {
		t.Error("an unrelated certificate in the message satisfied the pin")
	}
}

func testDesk(t *testing.T) *Desk {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	js := `{"url":"https://gw-hidden.example","name":"secret","hide":true,"ro_keys":["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA ro"],"rw_keys":["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB rw"]}`
	conf, err := parseDeskConf([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(t.TempDir(), "a.exe")
	_ = os.WriteFile(exe, []byte("MZ"+strings.Repeat("x", 100)), 0o700)
	d, err := newDesk(conf, false, t.TempDir(), exe)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { time.Sleep(200 * time.Millisecond); d.srv.an.Close() })
	return d
}

func TestModuleNotPlanted(t *testing.T) {
	d := testDesk(t)
	if _, _, err := d.trustedModule(); err == nil {
		t.Error("a module before the gateway named one")
	}
	good, err := d.installModule([]byte("MZ-trusted"))
	if err != nil {
		t.Fatal(err)
	}
	b := []byte("MZ-someone else")
	h := sha256.Sum256(b)
	p := d.modulePath(hex.EncodeToString(h[:]))
	_ = os.WriteFile(p, b, 0o700)
	_ = os.Chtimes(p, time.Now().Add(time.Hour), time.Now().Add(time.Hour))
	got, c, err := d.trustedModule()
	if err != nil || !samePath(got, good) {
		t.Fatal("wrong module", got, err)
	}
	if os.WriteFile(good, b, 0o700) == nil || os.Remove(good) == nil || os.Rename(good, good+"x") == nil {
		t.Error("the checked file can be changed before the start")
	}
	c.Close()
	if err := os.WriteFile(good, b, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.trustedModule(); err == nil {
		t.Error("a changed module is accepted")
	}
}

// a program file held open by trustedModule must still start
func TestHeldFileStarts(t *testing.T) {
	d := testDesk(t)
	b, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), "System32", "hostname.exe"))
	if err != nil {
		t.Skip(err)
	}
	if _, err := d.installModule(b); err != nil {
		t.Fatal(err)
	}
	p, c, err := d.trustedModule()
	if err != nil {
		t.Fatal(err)
	}
	err = exec.Command(p).Start()
	c.Close()
	if err != nil {
		t.Error(err)
	}
	time.Sleep(300 * time.Millisecond)
}

// own temp file: shows whether a read-mode command can call a method that the policy refuses elsewhere
func TestROMemberDefault(t *testing.T) {
	d := testDesk(t)
	f := filepath.Join(t.TempDir(), "x.txt")
	_ = os.WriteFile(f, []byte("1"), 0o600)
	c := `$PSDefaultParameterValues = @{'ForEach-Object:MemberName'='Delete'}; Get-Item '` + f + `' | ForEach-Object`
	an, _ := d.srv.an.Analyze(c)
	if err := checkRO(an, nil); err != nil {
		t.Log("refused:", err)
		return
	}
	var out, eb bytes.Buffer
	_, _ = d.srv.runPS(context.Background(), c, true, &out, &eb)
	if _, err := os.Stat(f); err != nil {
		t.Error("read mode changed a file", eb.String())
	} else {
		t.Error("accepted by the policy, no effect: ", eb.String())
	}
}

func TestHiddenErrors(t *testing.T) {
	_, err := parseDeskConf([]byte(`{"url":"ftp://gw-hidden.example","hide":true,"ro_keys":["k"]}`))
	if err == nil || strings.Contains(err.Error(), "gw-hidden") {
		t.Error("config error shows the address:", err)
	}
	s := friendlyLinkErr(errors.New(`server answered 301 Moved Permanently: <a href="https://gw-hidden.example/agent/link">Moved`))
	if strings.Contains(s, "gw-hidden") {
		t.Error("link error shows the address:", s)
	}
}

func TestHiddenDiag(t *testing.T) {
	for _, u := range []string{"https://gw-hidden.invalid", "https://127.0.0.1:9"} {
		c, _ := parseDeskConf([]byte(`{"url":"` + u + `","hide":true,"ro_keys":["k"]}`))
		r := diagnose(context.Background(), c)
		for _, l := range strings.Split(r.text(), "\n") {
			if strings.Contains(l, "gw-hidden") || strings.Contains(l, "127.0.0.1") {
				t.Error("diagnostics show the address:", l)
			}
		}
	}
}

// what icacls /grant:r leaves behind in a directory that somebody else made first

func TestWSHeaderAlloc(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	go func() { _, _ = b.Write([]byte{0x82, 127, 0, 0, 0, 0, 0, 0x10, 0, 0}); b.Close() }()
	ws := &wsConn{Conn: a, br: bufio.NewReader(a), client: true}
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	_, _ = ws.Read(make([]byte, 10))
	runtime.ReadMemStats(&m1)
	if k := (m1.TotalAlloc - m0.TotalAlloc) >> 10; k > 200 {
		t.Errorf("a 10-byte header made the reader allocate %d KiB", k)
	}
}

func TestROMethodNames(t *testing.T) {
	d := testDesk(t)
	// analysed only, never run
	an, _ := d.srv.an.Analyze(`(Get-WmiObject Win32_Volume).Format('NTFS')`)
	if err := checkRO(an, nil); err == nil {
		t.Error("the WMI method Format is accepted in read mode")
	}
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	_ = os.WriteFile(a, []byte("A"), 0o600)
	_ = os.WriteFile(b, []byte("B"), 0o600)
	c := `(Get-Item '` + a + `').Replace('` + b + `', '` + b + `.old')`
	an, _ = d.srv.an.Analyze(c)
	cerr := checkRO(an, nil)
	var out, eb bytes.Buffer
	_, _ = d.srv.runPS(context.Background(), c, true, &out, &eb)
	x, _ := os.ReadFile(b)
	if string(x) != "B" {
		t.Errorf("read mode changed a file (policy: %v)", cerr)
	}
	t.Logf("%.300s", eb.String())
}

func sddl(t *testing.T, p string) string {
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

func TestPrivateDir(t *testing.T) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := u.User.Sid.String()
	root := t.TempDir()
	t.Cleanup(func() { _ = exec.Command("icacls", root, "/reset", "/T", "/Q").Run() })
	dd := filepath.Join(root, "mcpdesk")
	// made by somebody who also gave himself access
	_ = os.MkdirAll(filepath.Join(dd, "work"), 0o700)
	if err := privateDir(dd, me); err != nil {
		t.Fatal(err)
	}
	if s := sddl(t, dd); !strings.HasPrefix(s, "O:"+me+"D:P") || strings.Count(s, "(A;") != 2 {
		t.Error("new directory:", s)
	}
	m, _ := filepath.Glob(dd + ".foreign-*")
	if len(m) != 1 {
		t.Error("the foreign directory was not moved aside", m)
	}
	// our own directory is kept (upgrade)
	if err := privateDir(dd, me); err != nil {
		t.Fatal(err)
	}
	if m, _ := filepath.Glob(dd + ".foreign-*"); len(m) != 1 {
		t.Error("our own directory was moved aside")
	}
	// owned by this user while administrators are expected
	want, _ := windows.SecurityDescriptorFromString("O:BAD:P(A;;FA;;;SY)")
	if privateOwner(dd, want) {
		t.Error("another owner is accepted")
	}
}

func TestPauseRace(t *testing.T) {
	d := testDesk(t)
	a, b := net.Pipe()
	defer b.Close()
	if !d.addStreams(a) {
		t.Fatal("not paused")
	}
	d.setPaused(true)
	if _, err := a.Write([]byte{1}); err == nil {
		t.Error("pause left the stream open")
	}
	if d.addStreams(b) {
		t.Error("a stream opened after the pause")
	}
}

func TestSwapExe(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "a.exe")
	_ = os.WriteFile(exe, []byte("old"), 0o700)
	if err := swapExe(exe, []byte("bad"), func(string) error { return errors.New("no start") }); err == nil {
		t.Fatal("broken build accepted")
	}
	if b, _ := os.ReadFile(exe); string(b) != "old" {
		t.Fatal("the working program is gone")
	}
	if err := swapExe(exe, []byte("new"), func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(exe)
	o, _ := os.ReadFile(exe + ".old")
	es, _ := os.ReadDir(filepath.Dir(exe))
	if string(b) != "new" || string(o) != "old" || len(es) != 2 {
		t.Fatal(string(b), string(o), len(es))
	}
	if err := probeExe(exe); err == nil {
		t.Error("garbage passed the start check")
	}
}

func TestROGuard(t *testing.T) {
	d := testDesk(t)
	for _, c := range []string{`$PSDefaultParameterValues = @{'Get-Date:Year'=1999}; Get-Date`, `$global:PSDefaultParameterValues = @{}`, `$PSDefaultParameterValues['Get-Date:Year']=1999; Get-Date`,
		`foreach ($PSDefaultParameterValues in @(@{'Get-Date:Year'=1999})) { Get-Date }`, `Get-Process | ForEach-Object`, `(Get-Item x).psbase.Replace('a','b')`, `(Get-Item x)."ps$('base')".Replace('a','b')`} {
		an, err := d.srv.an.Analyze(c)
		if err != nil {
			t.Fatal(err)
		}
		if checkRO(an, nil) == nil {
			t.Error("accepted:", c)
		}
		var out, eb bytes.Buffer // and without the text check the run-time guard holds
		if strings.Contains(c, "1999") {
			_, _ = d.srv.runPS(context.Background(), c, true, &out, &eb)
			if strings.Contains(out.String(), "1999") {
				t.Error("run time:", c)
			}
		}
	}
	for c, want := range map[string]string{`'a.b'.Replace('.', '-')`: "a-b", `'x','y' | % { $_.Replace('x','z') }`: "z", `(Get-Item C:\Windows\win.ini).Name.Replace('ini','txt')`: "win.txt",
		`Get-Process -Id $PID | % { $_.psobject.Properties.Name } | select -First 1`: "", `[string]::Format('{0:N1}', 1)`: "", `$h=@{}; foreach ($i in 1..3) { $h[$i]=1 }; $h.Count`: "3",
		`Get-CimInstance Win32_OperatingSystem | % { $_.Caption.Replace('Microsoft ','') }`: "Windows"} {
		an, _ := d.srv.an.Analyze(c)
		if err := checkRO(an, nil); err != nil {
			t.Error("refused:", c, err)
		}
		var out, eb bytes.Buffer
		code, err := d.srv.runPS(context.Background(), c, true, &out, &eb)
		if code != 0 || err != nil || !strings.Contains(out.String(), want) || eb.Len() > 0 {
			t.Errorf("%s: %d %v %q %q", c, code, err, out.String(), eb.String())
		}
	}
}

// Any bytes at the end of a program: no panic, nothing out of bounds, and the three readers agree.
func FuzzTrailer(f *testing.F) {
	js := `{"url":"https://gw.example","ro_keys":["k"]}`
	mk := func(mod, conf string) []byte {
		b := append([]byte("MZ-agent"), mod...)
		b = append(binary.LittleEndian.AppendUint32(b, uint32(len(mod))), viewMagic...)
		b = append(b, conf...)
		return append(binary.LittleEndian.AppendUint32(b, uint32(len(conf))), deskMagic...)
	}
	f.Add([]byte{})
	f.Add(mk("MZ-module", js))
	f.Add(mk("", ""))
	f.Add(append(bytes.Repeat([]byte{0xFF}, 20), deskMagic...))
	f.Add(append(bytes.Repeat([]byte{0xFF}, 20), viewMagic...))
	p := filepath.Join(f.TempDir(), "a.exe")
	f.Fuzz(func(t *testing.T, b []byte) {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Skip(err)
		}
		mem, merr := trailerOf(b)
		disk, derr := readTrailer(p)
		if (merr == nil) != (derr == nil && disk != nil) || !bytes.Equal(mem, disk) {
			t.Fatalf("memory %q %v, file %q %v", mem, merr, disk, derr)
		}
		if out, err := withHide(b); err == nil {
			js, err := trailerOf(out)
			if err != nil {
				t.Fatal(err)
			}
			if c, err := parseDeskConf(js); err == nil && !c.Hide {
				t.Fatal("not hidden")
			}
		}
		_, _ = embeddedModule(p)
	})
}

// the example configs in deploy/ are what people copy: they must be valid JSON
func TestDeployExamplesAreJSON(t *testing.T) {
	for _, f := range []string{"mcpwin.config.example.json", "config.example.json"} {
		b, err := os.ReadFile(filepath.Join("..", "deploy", f))
		if err != nil {
			t.Fatal(err)
		}
		var v map[string]any
		if err := json.Unmarshal(b, &v); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}
