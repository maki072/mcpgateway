//go:build windows

// mcp016op — the operator's app: the gateway's web panel in its own window (WebView2), plus what a browser
// tab cannot do: notices about chat messages, Win/Alt+Tab going to the remote PC, each screen in its own
// window, and a direct connection to the PC when the two see each other (LAN, VPN, UPnP).
package main

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"

	"github.com/jchv/go-webview2"
)

const version = "1.1.1"

var (
	base string // https://gateway (no trailing slash)
	wv   webview2.WebView
)

func dataDir() string {
	d, err := os.UserCacheDir() // %LOCALAPPDATA%
	if err != nil {
		d = os.TempDir()
	}
	d = filepath.Join(d, "mcp016op")
	_ = os.MkdirAll(d, 0o700)
	return d
}

// trailerURL reads the gateway address the gateway wrote at the end of this exe when it was downloaded.
func trailerURL() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	f, err := os.Open(exe)
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() < 16 {
		return ""
	}
	tail := make([]byte, 12)
	if _, err := f.ReadAt(tail, st.Size()-12); err != nil || string(tail[4:]) != "MCPOPAP1" {
		return ""
	}
	n := int64(binary.LittleEndian.Uint32(tail))
	if n <= 0 || n > 4096 || n > st.Size()-12 {
		return ""
	}
	js := make([]byte, n)
	if _, err := f.ReadAt(js, st.Size()-12-n); err != nil {
		return ""
	}
	var c struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(js, &c) != nil {
		return ""
	}
	return c.URL
}

// origin turns "https://host/ui/" into "https://host".
func origin(u string) string {
	p, err := url.Parse(strings.TrimSpace(u))
	if err != nil || p.Host == "" {
		return ""
	}
	// the gateway carries the operator's login: https only (plain http just for a gateway on this PC)
	if p.Scheme != "https" && !(p.Scheme == "http" && (p.Hostname() == "localhost" || p.Hostname() == "127.0.0.1")) {
		return ""
	}
	return p.Scheme + "://" + p.Host
}

func savedURL() string {
	b, _ := os.ReadFile(filepath.Join(dataDir(), "gateway.txt"))
	return strings.TrimSpace(string(b))
}

const askPage = `<!doctype html><html lang="ru"><meta charset="utf-8"><body style="font:15px system-ui;background:#0d1117;color:#e6edf3;display:flex;align-items:center;justify-content:center;height:100vh;margin:0">
<form id="f" style="background:#161b22;border:1px solid #30363d;border-radius:10px;padding:1.4rem;min-width:24rem">
<h3 style="margin-top:0">Адрес шлюза</h3><p style="color:#8b949e">Например https://gw.example.ru — тот же, что открываете в браузере.</p>
<input id="u" style="width:100%;padding:.4rem;background:#0d1117;color:#e6edf3;border:1px solid #30363d;border-radius:6px" placeholder="https://">
<p id="e" style="color:#f85149"></p><button style="padding:.4rem 1rem">Открыть</button></form>
<script>document.getElementById("f").onsubmit=async(e)=>{e.preventDefault();const r=await window.opSetURL(document.getElementById("u").value);if(r)document.getElementById("e").textContent=r;};</script></body></html>`

func main() {
	runtime.LockOSThread()
	start := flag.String("url", "", "page to open (a path of the gateway, or its address)")
	flag.Parse()

	base = origin(trailerURL())
	if base == "" {
		base = origin(savedURL())
	}
	page := "/ui/"
	if s := *start; s != "" {
		if strings.HasPrefix(s, "/") {
			page = s
		} else if o := origin(s); o != "" {
			base = o
			if p, err := url.Parse(s); err == nil && strings.HasPrefix(p.Path, "/ui/") {
				page = p.RequestURI()
			}
		}
	}

	w, h := 1280, 800
	title := mainTitle
	screen := strings.HasPrefix(page, "/ui/view")
	if screen {
		w, h = 1400, 900
		title = "mcp016 — экран"
	} else if alreadyRunning() {
		return
	}
	wv = webview2.NewWithOptions(webview2.WebViewOptions{
		AutoFocus: true,
		// the bound functions answer to the gateway's pages (and to the address form) only
		MessageSourceOK: func(uri string) bool { return pageAllowed(uri, base) },
		DataPath:        filepath.Join(dataDir(), "webview"),
		WindowOptions: webview2.WindowOptions{
			Title: title, Width: uint(w), Height: uint(h), Center: true,
		},
	})
	if wv == nil {
		msgBox("mcp016 — оператор", "Не удалось открыть окно: нужен Microsoft Edge WebView2 Runtime.\n\n"+
			"Он есть в Windows 11 и обновлённой Windows 10; иначе установите его с сайта Microsoft (Evergreen Runtime).")
		os.Exit(1)
	}
	defer wv.Destroy()
	hwnd := uintptr(wv.Window())

	_ = wv.Bind("opSetURL", func(u string) string {
		o := origin(u)
		if o == "" {
			return "Нужен адрес вида https://имя-сервера"
		}
		base = o
		_ = os.WriteFile(filepath.Join(dataDir(), "gateway.txt"), []byte(o), 0o600)
		wv.Dispatch(func() { wv.Navigate(base + "/ui/") })
		return ""
	})
	_ = wv.Bind("opOpen", func(path string) error {
		if !strings.HasPrefix(path, "/ui/") {
			return fmt.Errorf("bad path")
		}
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if kids.Add(1) > maxKids {
			kids.Add(-1)
			return fmt.Errorf("too many windows")
		}
		cmd := exec.Command(exe, "-url", base+path)
		if err := cmd.Start(); err != nil {
			kids.Add(-1)
			return err
		}
		go func() { _ = cmd.Wait(); kids.Add(-1) }()
		return nil
	})
	_ = wv.Bind("opNotify", func(title, text string) {
		notify(hwnd, title, text)
	})
	_ = wv.Bind("opCapture", func(on bool) {
		capture.Store(on)
	})
	_ = wv.Bind("opClose", func() {
		wv.Dispatch(func() { wv.Destroy() })
	})
	_ = wv.Bind("opDirect", func(pc string) (string, error) {
		o, err := direct.offer(base)
		if err != nil {
			return "", err
		}
		b, _ := json.Marshal(o)
		return string(b), nil
	})
	_ = wv.Bind("opVersion", func() string { return version })

	if base == "" {
		wv.SetHtml(askPage)
	} else {
		wv.Navigate(base + page)
	}
	if !screen {
		keepInTray(hwnd)
	}
	installHook(hwnd)
	defer removeHook()
	defer removeTray()
	defer direct.close()
	wv.Run()
}

// maxKids caps the windows one process may open for its page (a page must not be able to fork-bomb the PC).
const maxKids = 6

var kids atomic.Int32

// pageAllowed: a page may call the bound functions when it is served by the gateway; the address form
// (SetHtml, "about:blank") only while no gateway is known yet.
func pageAllowed(uri, gateway string) bool {
	if gateway == "" {
		return uri == "about:blank"
	}
	return origin(uri) == gateway
}
