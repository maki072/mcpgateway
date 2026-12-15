//go:build windows

package main

// Needs the WebView2 runtime and shows a (minimised) window for a few seconds: MCPOP_E2E=1 go test -run TestBridgeOrigin
// Page A is "the gateway"; page B (another port, so another origin) is where the window is sent afterwards.
// B must not be able to reach the bound function, neither by name nor by the raw message channel; A must.

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"
)

func TestBridgeOrigin(t *testing.T) {
	if os.Getenv("MCPOP_E2E") != "1" {
		t.Skip("set MCPOP_E2E=1 (needs WebView2, opens a window)")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	la, _ := net.Listen("tcp", "127.0.0.1:0")
	lb, _ := net.Listen("tcp", "127.0.0.1:0")
	pa, pb := la.Addr().(*net.TCPAddr).Port, lb.Addr().(*net.TCPAddr).Port
	var mu sync.Mutex
	var calls []string
	call := func(s string) { mu.Lock(); calls = append(calls, s); mu.Unlock() }
	script := `async function go(tag){
  try{ await Promise.race([window.opProbe(tag+"/named"), new Promise(r=>setTimeout(r,500))]); }catch(e){}
  try{ window.chrome.webview.postMessage(JSON.stringify({id:900,method:"opProbe",params:[tag+"/raw"]})); }catch(e){}
}`
	pageA := fmt.Sprintf(`<!doctype html><script>%s go("A");setTimeout(()=>{location.href="http://127.0.0.1:%d/"},2500)</script>`, script, pb)
	pageB := fmt.Sprintf(`<!doctype html><script>%s go("B")</script>`, script)
	go http.Serve(la, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, pageA)
	}))
	go http.Serve(lb, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, pageB)
	}))

	gw := fmt.Sprintf("http://127.0.0.1:%d", pa)
	wv := webview2.NewWithOptions(webview2.WebViewOptions{
		DataPath:        filepath.Join(os.TempDir(), "mcpop-e2e-wv"), // WebView2 keeps its files busy a while after exit: no TempDir cleanup
		MessageSourceOK: func(u string) bool { return pageAllowed(u, gw) },
		WindowOptions:   webview2.WindowOptions{Title: "mcp016op test", Width: 400, Height: 300},
	})
	if wv == nil {
		t.Skip("no WebView2 runtime")
	}
	defer wv.Destroy()
	_ = wv.Bind("opProbe", func(s string) string { call(s); return "ok" })
	windows.NewLazySystemDLL("user32.dll").NewProc("ShowWindow").Call(uintptr(wv.Window()), 6) // minimised
	wv.Navigate(gw + "/")
	go func() { time.Sleep(6 * time.Second); wv.Dispatch(func() { wv.Terminate() }) }()
	wv.Run()
	mu.Lock()
	defer mu.Unlock()
	got := strings.Join(calls, ",")
	if !strings.Contains(got, "A/named") || !strings.Contains(got, "A/raw") {
		t.Errorf("the gateway page lost its bridge: %s", got)
	}
	if strings.Contains(got, "B/") {
		t.Errorf("a page of another origin reached the bridge: %s", got)
	}
}
