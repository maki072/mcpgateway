package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// dataApp is an App with an empty knowledge base and tmp root.
func dataApp(t testing.TB) *App {
	d := t.TempDir()
	kb, err := openKBStore(filepath.Join(d, "kb.db"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := openFS(kb, filepath.Join(d, "tmp"))
	if err != nil {
		t.Fatal(err)
	}
	au, err := openAudit(filepath.Join(d, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	_, local, _ := net.ParseCIDR("127.0.0.0/8")
	t.Cleanup(func() { kb.Close(); f.roots["tmp"].Close(); au.f.Close() })
	return &App{cfg: &Config{LoginURL: "https://gw"}, fsys: f, audit: au, trustedNets: []*net.IPNet{local}}
}

func fsOp(a *App, args map[string]any) (string, error) {
	b, _ := json.Marshal(args)
	for _, x := range tools() {
		if x.Name == "fs" {
			s, _, err := x.Run(context.Background(), a, b)
			return s, err
		}
	}
	return "", errors.New("no fs tool")
}

func mustWrite(t testing.TB, a *App, root, rel, body string) {
	t.Helper()
	if _, err := a.fsys.write(root, rel, body, "create"); err != nil {
		t.Fatal(err)
	}
}

// parallel runs fn(0..n-1) at once and reports every error.
func parallel(t *testing.T, n int, fn func(i int) error) {
	t.Helper()
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := fn(i); err != nil {
				t.Errorf("call %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
}

func TestDataParallelPatch(t *testing.T) {
	for _, root := range []string{"kb", "tmp"} {
		a := dataApp(t)
		var sb strings.Builder
		for i := 0; i < 20; i++ {
			fmt.Fprintf(&sb, "k%02d=old\n", i)
		}
		mustWrite(t, a, root, "n.md", sb.String())
		parallel(t, 20, func(i int) error {
			_, err := fsOp(a, map[string]any{"op": "patch", "root": root, "path": "n.md",
				"old": fmt.Sprintf("k%02d=old", i), "new": fmt.Sprintf("k%02d=new", i)})
			return err
		})
		s, _, _ := a.fsys.read(root, "n.md", 0, 0)
		if n := strings.Count(s, "=new"); n != 20 {
			t.Errorf("%s: %d of 20 confirmed patches are in the file", root, n)
		}
	}
}

func TestDataParallelLog(t *testing.T) {
	a := dataApp(t)
	mustWrite(t, a, "kb", "n/card.md", "---\ntitle: x\n---\n# x\n")
	parallel(t, 20, func(i int) error {
		_, err := a.fsys.kbLog("n", fmt.Sprintf("entry-%02d.", i))
		return err
	})
	var all string
	if err := a.fsys.kb.db.QueryRow(`SELECT group_concat(body) FROM nodes WHERE path LIKE 'n/log/%'`).Scan(&all); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if !strings.Contains(all, fmt.Sprintf("entry-%02d.", i)) {
			t.Errorf("entry %d is lost", i)
		}
	}
}

func TestDataLogKeepsBigCard(t *testing.T) {
	a := dataApp(t)
	mustWrite(t, a, "kb", "n/card.md", "---\ntitle: x\nupdated: 2020-01-01\n---\n"+strings.Repeat("a", maxRead)+"TAIL")
	if _, err := a.fsys.kbLog("n", "hello"); err != nil {
		t.Fatal(err)
	}
	var body string
	if err := a.fsys.kb.db.QueryRow(`SELECT body FROM nodes WHERE path='n/card.md'`).Scan(&body); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(body, "TAIL") || strings.Contains(body, "2020-01-01") {
		t.Errorf("card cut or not updated: %d bytes", len(body))
	}
}

func TestDataFindPastLogs(t *testing.T) {
	a := dataApp(t)
	for i := 0; i < ftsMax+20; i++ {
		mustWrite(t, a, "kb", fmt.Sprintf("p/log/%03d.md", i), "nginx nginx nginx")
	}
	mustWrite(t, a, "kb", "q/card.md", "---\ntags: [web]\n---\n# card\n"+strings.Repeat("word ", 400)+" nginx")
	for _, tags := range [][]string{nil, {"web"}} {
		for _, logs := range []bool{false, true} {
			base := "."
			if logs {
				base = "q"
			}
			if s, err := a.fsys.kbFind("nginx", tags, base, logs, 5); !strings.Contains(s, "q/card.md") {
				t.Errorf("tags %v, logs %v: %q %v", tags, logs, s, err)
			}
		}
	}
}

func TestDataNames(t *testing.T) {
	a := dataApp(t)
	for _, bad := range []string{strings.Repeat("n", 300) + ".md", "a\nprojects/x/card.md | forged"} {
		for _, root := range []string{"kb", "tmp"} {
			if _, err := a.fsys.write(root, bad, "x", "create"); err == nil {
				t.Errorf("%s accepts the name %.40q", root, bad)
			}
		}
	}
	// notes from before the check must not stop the export
	if _, err := a.fsys.kb.db.Exec(`INSERT INTO nodes(path,kind,body,mtime) VALUES(?,'file','x','')`, strings.Repeat("n", 300)+".md"); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, a, "kb", "ok.md", "x")
	if n, err := a.fsys.kb.exportDir(filepath.Join(t.TempDir(), "e")); err != nil || n != 1 {
		t.Errorf("export: %d notes, %v", n, err)
	}
}

func TestDataParallelWriters(t *testing.T) {
	a := dataApp(t)
	parallel(t, 12, func(g int) error {
		for i := 0; i < 15; i++ {
			if _, err := a.fsys.write("kb", fmt.Sprintf("w/%d.md", g), strings.Repeat("x", 20000)+fmt.Sprint(i), "overwrite"); err != nil {
				return err
			}
			if _, err := a.fsys.kbFind("x", nil, ".", true, 3); err != nil {
				return err
			}
		}
		return nil
	})
}

// dripReader sends one byte every 100 ms.
type dripReader struct{ n int }

func (s *dripReader) Read(p []byte) (int, error) {
	if s.n == 0 {
		return 0, io.EOF
	}
	s.n--
	time.Sleep(100 * time.Millisecond)
	p[0] = 'x'
	return 1, nil
}

func TestDataUpload(t *testing.T) {
	a := dataApp(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(a.uploadPut))
	srv.Config.ReadTimeout = time.Second
	srv.Start()
	defer srv.Close()
	put := func(body io.Reader, n int64) int {
		msg, err := a.newUpload("f.txt", 1)
		if err != nil {
			t.Fatal(err)
		}
		tok := strings.Fields(msg[strings.Index(msg, "/up/")+4:])[0]
		rq, _ := http.NewRequest("PUT", srv.URL+"/up/"+tok, body)
		rq.ContentLength = n
		resp, err := http.DefaultClient.Do(rq)
		if err != nil {
			return 0 // the server may close the connection while the body is being sent
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	mustWrite(t, a, "tmp", "f.txt", "precious")
	if code := put(bytes.NewReader(make([]byte, 2<<20)), -1); code == 200 {
		t.Error("an upload over the limit is accepted")
	}
	if s, _, err := a.fsys.read("tmp", "f.txt", 0, 0); s != "precious" {
		t.Errorf("a refused upload destroyed the file that was there: %v", err)
	}
	if code := put(&dripReader{20}, 20); code != 200 { // twice the server's ReadTimeout
		t.Errorf("a slow upload is cut: %d", code)
	}
	if s, _, _ := a.fsys.read("tmp", "f.txt", 0, 0); len(s) != 20 {
		t.Errorf("uploaded %d bytes of 20", len(s))
	}
	if l, _ := filepath.Glob(filepath.Join(a.fsys.roots["tmp"].Name(), ".part-*")); len(l) != 0 {
		t.Errorf("leftovers: %v", l)
	}
}

func writeTGZ(t testing.TB, a *App, name string, fill func(*tar.Writer)) {
	fh, err := a.fsys.roots["tmp"].Create(name)
	if err != nil {
		t.Fatal(err)
	}
	gz, _ := gzip.NewWriterLevel(fh, gzip.BestSpeed)
	tw := tar.NewWriter(gz)
	fill(tw)
	tw.Close()
	gz.Close()
	if err := fh.Close(); err != nil {
		t.Fatal(err)
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestDataImport(t *testing.T) {
	a := dataApp(t)
	writeTGZ(t, a, "big.tgz", func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "big.bin", Size: maxImportRaw + 1<<20, Typeflag: tar.TypeReg, Mode: 0o600})
		_, _ = io.CopyN(tw, zeroReader{}, maxImportRaw+1<<20)
	})
	if s, err := a.importArchive("big.tgz", "", false, false); err == nil {
		t.Errorf("unpacked without a limit: %s", s)
	}
	writeTGZ(t, a, "names.tgz", func(tw *tar.Writer) {
		for _, n := range []string{"ok.md", "../up.md", "/abs.md", ".history/h.md"} {
			_ = tw.WriteHeader(&tar.Header{Name: n, Size: 1, Typeflag: tar.TypeReg, Mode: 0o600})
			_, _ = tw.Write([]byte("x"))
		}
	})
	for _, pre := range []string{".history", "../x", "a/../../b"} {
		_, _ = a.importArchive("names.tgz", pre, false, false)
	}
	var n int
	if err := a.fsys.kb.db.QueryRow(`SELECT count(*) FROM nodes WHERE kind='file'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d notes stored under a bad prefix, %v", n, err)
	}
	if s, err := a.importArchive("names.tgz", "", false, false); err != nil {
		t.Errorf("a good archive: %s %v", s, err)
	}
	if _, _, err := a.fsys.read("kb", "ok.md", 0, 0); err != nil {
		t.Errorf("the good note is missing: %v", err)
	}
}

func TestDataTailLines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l")
	for _, c := range []struct {
		text string
		n    int
		want int
		last string
	}{{"", 5, 0, ""}, {"a\nb\nc\n", 2, 2, "c"}, {"old\n" + strings.Repeat("x", 2<<20) + "\nnew\n", 5, 3, "new"}} {
		if err := os.WriteFile(p, []byte(c.text), 0o600); err != nil {
			t.Fatal(err)
		}
		l, err := tailLines(p, c.n)
		if err != nil || len(l) != c.want || len(l) > 0 && l[len(l)-1] != c.last {
			t.Errorf("%.10q: %d lines, %v", c.text, len(l), err)
		}
	}
}

func TestDataTrustedPlaces(t *testing.T) {
	for _, trusted := range []bool{true, false} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		l := newLimitListener(ln, 64, 20, func(net.IP) bool { return trusted })
		l.total = 18 // everything but the reserve is taken
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				_, _ = c.Write([]byte("ok"))
			}
		}()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err = io.ReadFull(c, make([]byte, 2))
		if (err == nil) != trusted {
			t.Errorf("trusted %v: %v", trusted, err)
		}
		c.Close()
		l.Close()
	}
}

func TestDataSessionEnd(t *testing.T) {
	ended := func(ss *uiSession) bool {
		select {
		case <-ss.done:
			return true
		default:
			return false
		}
	}
	s := newUISessions()
	tok, one := s.create("")
	_, two := s.create("")
	s.drop(tok)
	s.drop(tok) // a second sign-out must not panic
	if !ended(one) || ended(two) {
		t.Errorf("after sign-out: %v %v", ended(one), ended(two))
	}
	keep, three := s.create("")
	s.dropOthers(keep)
	if !ended(two) || ended(three) {
		t.Errorf("after a password change: %v %v", ended(two), ended(three))
	}
}

func FuzzImportName(f *testing.F) {
	for _, s := range []string{"ok.md", "../up.md", "/abs.md", ".history/h.md", "a/../../b.md", "a\\..\\..\\b.md"} {
		f.Add(s)
	}
	a := dataApp(f)
	f.Fuzz(func(t *testing.T, name string) {
		writeTGZ(t, a, "f.tgz", func(tw *tar.Writer) {
			if tw.WriteHeader(&tar.Header{Name: name, Size: 1, Typeflag: tar.TypeReg, Mode: 0o600}) == nil {
				_, _ = tw.Write([]byte("x"))
			}
		})
		_, _ = a.importArchive("f.tgz", "in", true, false)
		var n int
		if err := a.fsys.kb.db.QueryRow(`SELECT count(*) FROM nodes WHERE path<>'in' AND path NOT LIKE 'in/%'`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%q left the prefix (%d, %v)", name, n, err)
		}
	})
}
