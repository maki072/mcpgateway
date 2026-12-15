package main

// Live screen control and chat on the agent side. Screen control lives in a separate program, the view module
// (mcp016view.exe): the gateway pushes it over a stream when this PC lacks the build it serves, or a "full"
// download carries it inside the agent ("MCPVIEW1" block before the configuration block). For a view stream
// the agent asks the user when the gateway says so, starts the module where the user's desktop is (in the
// service: in the console session, as SYSTEM, so that UAC prompts and the lock screen are visible too) and
// splices the stream to the module's stdin/stdout. The module reports what the operator does on stderr.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	viewMagic  = "MCPVIEW1"
	viewMaxMod = 64 << 20
)

var modMu sync.Mutex // one module download or extraction at a time

// moduleDir: the service keeps the module next to its program (%ProgramFiles%, administrators only), because it
// runs it as SYSTEM; the window keeps it in the user's own data directory.
func (d *Desk) moduleDir() string {
	if d.service {
		return filepath.Join(filepath.Dir(d.exe), "modules")
	}
	return filepath.Join(userDataDir(), "modules")
}

func (d *Desk) modulePath(sum string) string {
	return filepath.Join(d.moduleDir(), "mcp016view-"+sum[:16]+".exe")
}

func fileSHA(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// embeddedModule returns the view module carried inside a full build of the agent, or nil.
func embeddedModule(exe string) ([]byte, error) {
	f, err := os.Open(exe)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := st.Size()
	tail := make([]byte, 12)
	if size < 24 {
		return nil, nil
	}
	if _, err := f.ReadAt(tail, size-12); err != nil {
		return nil, err
	}
	end := size // where the module block ends
	if string(tail[4:]) == deskMagic {
		n := int64(binary.LittleEndian.Uint32(tail[:4]))
		if n <= 0 || n > deskMaxTrail || n > size-24 {
			return nil, nil
		}
		end = size - 12 - n
		if _, err := f.ReadAt(tail, end-12); err != nil {
			return nil, err
		}
	}
	if string(tail[4:]) != viewMagic {
		return nil, nil
	}
	m := int64(binary.LittleEndian.Uint32(tail[:4]))
	if m <= 2 || m > viewMaxMod || m > end-12 {
		return nil, errors.New("damaged module block")
	}
	b := make([]byte, m)
	if _, err := f.ReadAt(b, end-12-m); err != nil {
		return nil, err
	}
	if string(b[:2]) != "MZ" {
		return nil, errors.New("damaged module block")
	}
	return b, nil
}

// installModule writes a module build into the module directory (via a temporary file) and drops older builds.
func (d *Desk) installModule(b []byte) (string, error) {
	s := sha256.Sum256(b)
	sum := hex.EncodeToString(s[:])
	dir := d.moduleDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	p := d.modulePath(sum)
	if fileSHA(p) == sum {
		d.modSHA = sum
		return p, nil
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o700); err != nil {
		return "", err
	}
	_ = os.Remove(p)
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return "", err
	}
	d.modSHA = sum
	if es, err := os.ReadDir(dir); err == nil {
		for _, e := range es {
			if n := filepath.Join(dir, e.Name()); n != p && strings.HasPrefix(e.Name(), "mcp016view-") {
				_ = os.Remove(n) // fails while an old build runs: removed next time
			}
		}
	}
	return p, nil
}

// extractEmbedded installs the module of a full build at start, so that no download is needed later.
func (d *Desk) extractEmbedded() {
	b, err := embeddedModule(d.exe)
	if err != nil || b == nil {
		return
	}
	modMu.Lock()
	defer modMu.Unlock()
	if d.modSHA != "" { // the gateway was quicker, and its build is the current one
		return
	}
	if _, err := d.installModule(b); err != nil {
		d.addLog("warn", "модуль управления экраном не распакован: "+err.Error())
	}
}

// openModule answers the gateway's "module" stream: HAVE, or NEED and then the module's bytes, OK when stored.
func (d *Desk) openModule(ctx context.Context, tok, sum string, size int) {
	if tok == "" || len(tok) > 128 || len(sum) != 64 {
		return
	}
	ws, err := d.conf.dialGateway(ctx, "/agent/stream", map[string]string{"X-Desk-Token": tok})
	if err != nil {
		d.addLog("warn", "не удалось открыть сеанс: "+friendlyLinkErr(err))
		return
	}
	defer ws.Close()
	modMu.Lock()
	defer modMu.Unlock()
	if fileSHA(d.modulePath(sum)) == sum {
		d.modSHA = sum
		_, _ = ws.Write([]byte("HAVE\n"))
		return
	}
	if size <= 2 || size > viewMaxMod {
		_, _ = ws.Write([]byte("ERR bad module size\n"))
		return
	}
	if _, err := ws.Write([]byte("NEED\n")); err != nil {
		return
	}
	d.addLog("info", "загружается модуль управления экраном…")
	_ = ws.SetReadDeadline(time.Now().Add(5 * time.Minute))
	b := make([]byte, size)
	if _, err := io.ReadFull(ws, b); err != nil {
		d.addLog("warn", "модуль управления экраном не загрузился: "+friendlyLinkErr(err))
		return
	}
	s := sha256.Sum256(b)
	if hex.EncodeToString(s[:]) != sum || string(b[:2]) != "MZ" {
		_, _ = ws.Write([]byte("ERR checksum mismatch\n"))
		d.addLog("warn", "модуль управления экраном повреждён при загрузке")
		return
	}
	if _, err := d.installModule(b); err != nil {
		_, _ = ws.Write([]byte("ERR " + err.Error() + "\n"))
		return
	}
	_, _ = ws.Write([]byte("OK\n"))
	d.addLog("info", "модуль управления экраном установлен")
}

// trustedModule returns the module whose full checksum came from the gateway (it names the module before every
// session) or from this program's own body. The file stays open without write and delete sharing: until the
// caller closes it, what was checked is what starts.
func (d *Desk) trustedModule() (string, io.Closer, error) {
	modMu.Lock()
	defer modMu.Unlock()
	if d.modSHA == "" {
		return "", nil, errors.New("модуль управления экраном не загружен")
	}
	p := d.modulePath(d.modSHA)
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return "", nil, err
	}
	h, err := windows.CreateFile(u, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return "", nil, errors.New("модуль управления экраном не загружен")
	}
	f := os.NewFile(uintptr(h), p)
	s := sha256.New()
	if _, err := io.Copy(s, f); err != nil || hex.EncodeToString(s.Sum(nil)) != d.modSHA {
		f.Close()
		return "", nil, errors.New("модуль управления экраном повреждён")
	}
	return p, f, nil
}

// viewProc is a running module.
type viewProc struct {
	stdin  io.WriteCloser
	stdout io.ReadCloser
	stderr io.ReadCloser
	kill   func()
	wait   func()
}

// startModule runs the module where the user's desktop is.
func (d *Desk) startModule(exe string, sid uint32) (*viewProc, error) {
	args := []string{"serve"}
	if d.service {
		return startInSession(exe, args, sid)
	}
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	er, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &viewProc{stdin: in, stdout: out, stderr: er, kill: func() { _ = cmd.Process.Kill() }, wait: func() { _ = cmd.Wait() }}, nil
}

// inheritMu: a child started with inheritable handles must not get the pipe ends of another one being started,
// or that other module would never see the end of its input.
var inheritMu sync.Mutex

// startInSession starts exe in session sid with the service's (SYSTEM) token and pipes for stdio.
func startInSession(exe string, args []string, sid uint32) (*viewProc, error) {
	var cur, dup windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_ADJUST_DEFAULT|windows.TOKEN_ADJUST_SESSIONID, &cur); err != nil {
		return nil, err
	}
	defer cur.Close()
	if err := windows.DuplicateTokenEx(cur, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &dup); err != nil {
		return nil, err
	}
	defer dup.Close()
	if err := windows.SetTokenInformation(dup, windows.TokenSessionId, (*byte)(unsafe.Pointer(&sid)), 4); err != nil {
		return nil, fmt.Errorf("SetTokenInformation: %w", err)
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
	var pipes [3][2]windows.Handle // [i][0] read end, [i][1] write end
	closeAll := func() {
		for _, p := range pipes {
			for _, h := range p {
				if h != 0 {
					windows.CloseHandle(h)
				}
			}
		}
	}
	inheritMu.Lock()
	defer inheritMu.Unlock()
	for i := range pipes {
		if err := windows.CreatePipe(&pipes[i][0], &pipes[i][1], sa, 0); err != nil {
			closeAll()
			return nil, err
		}
	}
	// our ends must not be inherited
	_ = windows.SetHandleInformation(pipes[0][1], windows.HANDLE_FLAG_INHERIT, 0)
	_ = windows.SetHandleInformation(pipes[1][0], windows.HANDLE_FLAG_INHERIT, 0)
	_ = windows.SetHandleInformation(pipes[2][0], windows.HANDLE_FLAG_INHERIT, 0)
	cmdline, _ := windows.UTF16PtrFromString(joinArgs(append([]string{exe}, args...)))
	desk, _ := windows.UTF16PtrFromString(`winsta0\default`)
	si := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})), Desktop: desk, Flags: windows.STARTF_USESTDHANDLES,
		StdInput: pipes[0][0], StdOutput: pipes[1][1], StdErr: pipes[2][1]}
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(dup, nil, cmdline, nil, nil, true, windows.CREATE_NO_WINDOW, nil, nil, &si, &pi); err != nil {
		closeAll()
		return nil, fmt.Errorf("CreateProcessAsUser: %w", err)
	}
	windows.CloseHandle(pi.Thread)
	windows.CloseHandle(pipes[0][0]) // the child's ends
	windows.CloseHandle(pipes[1][1])
	windows.CloseHandle(pipes[2][1])
	proc := pi.Process
	var once sync.Once
	return &viewProc{
		stdin:  os.NewFile(uintptr(pipes[0][1]), "view-in"),
		stdout: os.NewFile(uintptr(pipes[1][0]), "view-out"),
		stderr: os.NewFile(uintptr(pipes[2][0]), "view-err"),
		kill:   func() { _ = windows.TerminateProcess(proc, 1) },
		wait: func() {
			_, _ = windows.WaitForSingleObject(proc, windows.INFINITE)
			once.Do(func() { windows.CloseHandle(proc) })
		},
	}, nil
}

// askView puts the question on the user's screen; true = allowed.
func (d *Desk) askView(sid uint32) (bool, string) {
	r, err := sendMessageTo(sid, "Удалённая помощь"+d.conf.wrap(" — ", ""),
		"Оператор просит доступ к экрану: он будет видеть ваш экран и сможет управлять мышью и клавиатурой, передавать файлы.\n\nРазрешить?",
		mbYesNo|mbIconQuest, 60*time.Second, true)
	switch {
	case err != nil:
		return false, "не удалось спросить пользователя: " + err.Error()
	case r == idYes:
		return true, ""
	case r == idTimeout:
		return false, "пользователь не ответил за минуту"
	}
	return false, "пользователь отказал в доступе к экрану"
}

// openView serves a live screen session: "OK" or "ERR <reason>" first, then the module's protocol.
func (d *Desk) openView(ctx context.Context, tok string, ask bool, want uint32) {
	if tok == "" || len(tok) > 128 {
		return
	}
	ws, err := d.conf.dialGateway(ctx, "/agent/stream", map[string]string{"X-Desk-Token": tok})
	if err != nil {
		d.addLog("warn", "не удалось открыть сеанс: "+friendlyLinkErr(err))
		return
	}
	defer ws.Close()
	refuse := func(why string) {
		_, _ = ws.Write([]byte("ERR " + why + "\n"))
		d.addLog("deny", "экран не открыт: "+why)
	}
	d.mu.Lock()
	paused := d.st.Paused
	d.mu.Unlock()
	if paused {
		refuse("доступ приостановлен пользователем")
		return
	}
	if want == 0 {
		want = d.sessWant.Load()
	}
	sid, err := d.sessionFor(want)
	if err != nil {
		refuse(err.Error())
		return
	}
	if ask {
		if ok, why := d.askView(sid); !ok {
			refuse(why)
			return
		}
	}
	exe, held, err := d.trustedModule()
	if err != nil {
		refuse(err.Error())
		return
	}
	p, err := d.startModule(exe, sid)
	held.Close() // the running image cannot be changed any more
	if err != nil {
		refuse("модуль не запустился: " + err.Error())
		return
	}
	defer p.wait()
	defer p.kill()
	if !d.addStreams(ws) { // paused while the question was on the screen
		refuse("доступ приостановлен пользователем")
		return
	}
	d.mu.Lock()
	d.st.Viewing++
	d.mu.Unlock()
	d.addLog("info", "оператор подключился к экрану")
	d.connDelta(1)
	defer func() {
		d.mu.Lock()
		delete(d.streams, ws)
		d.st.Viewing--
		d.mu.Unlock()
		d.connDelta(-1)
		d.addLog("info", "оператор отключился от экрана")
	}()
	if _, err := ws.Write([]byte("OK\n")); err != nil {
		return
	}
	if d.service { // before the module's own messages: what the viewer's session list shows
		if _, err := ws.Write(sessionsInfo(listSessions(), sid)); err != nil {
			return
		}
	}
	go d.moduleLog(p.stderr)
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(p.stdin, ws); p.stdin.Close(); done <- struct{}{} }()
	go func() { _, _ = io.Copy(ws, p.stdout); done <- struct{}{} }()
	<-done
}

// moduleLog shows what the module reports ("LOG <kind> <text>") in the window and the audit log.
func (d *Desk) moduleLog(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 16<<10)
	other := 0
	for sc.Scan() {
		if sc.Text() == "SAS" { // Ctrl+Alt+Del: Windows takes it only from the service process itself
			if err := d.sendSAS(); err != nil {
				d.addLog("warn", "Ctrl+Alt+Del не отправлен: "+err.Error())
			}
			continue
		}
		f := strings.SplitN(sc.Text(), " ", 3)
		if len(f) < 3 || f[0] != "LOG" { // a crash report: keep its first lines in the audit log
			if other < 12 && strings.TrimSpace(sc.Text()) != "" {
				other++
				d.srv.audit.log(map[string]any{"ev": "view", "kind": "stderr", "text": clip(sc.Text(), 300)})
				if other == 1 {
					d.addLog("warn", "модуль экрана: "+clip(sc.Text(), 200))
				}
			}
			continue
		}
		kind := f[1]
		switch kind {
		case "read", "write", "info", "warn", "deny":
		default:
			kind = "info"
		}
		text := clip(strings.TrimSpace(f[2]), 300)
		d.addLog(kind, text)
		d.srv.audit.log(map[string]any{"ev": "view", "kind": kind, "text": text})
		d.touch()
	}
}

// ---- chat ----

// chatFromOperator shows the operator's message and makes sure the user notices it.
func (d *Desk) chatFromOperator(text string) {
	text = strings.TrimSpace(clip(text, 2000))
	if text == "" {
		return
	}
	d.addLog("chat-op", text)
	d.chatNew.Store(true)
	d.changed()
	if !d.service { // the tray icon offers the answer window
		flashConsole()
		return
	}
	if sid, err := d.userSession(); err == nil && serviceTrays.running(sid) {
		return
	}
	// no icon there (the sign-in screen, say): a plain message box
	go d.sendMessage("Сообщение оператора", text+"\n\nОтветить можно в окне «Удалённая помощь» (ярлык на рабочем столе).", mbIconInfo, 10*time.Minute, false)
}

// sendChat sends what the user typed (or call=true: "call the operator") to the gateway.
func (d *Desk) sendChat(text string, call bool) error {
	text = strings.TrimSpace(clip(text, 2000))
	if text == "" && !call {
		return nil
	}
	d.mu.Lock()
	ch := d.ctrlOut
	d.mu.Unlock()
	if ch == nil {
		return errors.New("нет связи с сервером, сообщение не отправлено")
	}
	t := "chat"
	if call {
		t = "call"
	}
	select {
	case ch <- ctrlMsg{T: t, Text: text}:
	case <-time.After(3 * time.Second):
		return errors.New("связь занята, попробуйте ещё раз")
	}
	if call {
		d.addLog("chat-me", "вы позвали оператора")
	} else {
		d.addLog("chat-me", text)
	}
	return nil
}

var procFlashWindowEx = user32.NewProc("FlashWindowEx")
var procGetConsoleWindow = kernel32.NewProc("GetConsoleWindow")

// flashConsole blinks the window in the taskbar until the user looks at it.
func flashConsole() {
	hw, _, _ := procGetConsoleWindow.Call()
	if hw == 0 {
		return
	}
	fi := struct {
		Size    uint32
		Hwnd    uintptr
		Flags   uint32
		Count   uint32
		Timeout uint32
	}{Hwnd: hw, Flags: 0x3 | 0xC, Count: 5} // FLASHW_ALL | FLASHW_TIMERNOFG
	fi.Size = uint32(unsafe.Sizeof(fi))
	procFlashWindowEx.Call(uintptr(unsafe.Pointer(&fi)))
}

var procSendSAS = windows.NewLazySystemDLL("sas.dll").NewProc("SendSAS")

// sendSAS presses Ctrl+Alt+Del on the PC. SendSAS(FALSE) works only when a service calls it, and only with the
// SoftwareSASGeneration policy allowing services (bit 1), which this sets.
func (d *Desk) sendSAS() error {
	if !d.service {
		return errors.New("нужна установленная служба")
	}
	if err := procSendSAS.Find(); err != nil {
		return errors.New("SendSAS недоступен в этой версии Windows")
	}
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	if v, _, err := k.GetIntegerValue("SoftwareSASGeneration"); err != nil || v&1 == 0 {
		_ = k.SetDWordValue("SoftwareSASGeneration", uint32(v|1))
	}
	k.Close()
	procSendSAS.Call(0)
	return nil
}
