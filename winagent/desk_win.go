package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	user32                        = windows.NewLazySystemDLL("user32.dll")
	kernel32                      = windows.NewLazySystemDLL("kernel32.dll")
	wtsapi32                      = windows.NewLazySystemDLL("wtsapi32.dll")
	procSetThreadExecutionState   = kernel32.NewProc("SetThreadExecutionState")
	procGlobalAlloc               = kernel32.NewProc("GlobalAlloc")
	procGlobalLock                = kernel32.NewProc("GlobalLock")
	procGlobalUnlock              = kernel32.NewProc("GlobalUnlock")
	procOpenClipboard             = user32.NewProc("OpenClipboard")
	procCloseClipboard            = user32.NewProc("CloseClipboard")
	procEmptyClipboard            = user32.NewProc("EmptyClipboard")
	procGetClipboardData          = user32.NewProc("GetClipboardData")
	procSetClipboardData          = user32.NewProc("SetClipboardData")
	procWTSSendMessageW           = wtsapi32.NewProc("WTSSendMessageW")
	procWTSQuerySessionInfoW      = wtsapi32.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMemory             = wtsapi32.NewProc("WTSFreeMemory")
	procOpenInputDesktop          = user32.NewProc("OpenInputDesktop")
	procSetThreadDesktop          = user32.NewProc("SetThreadDesktop")
	procCloseDesktop              = user32.NewProc("CloseDesktop")
	procSetProcessDpiAwarenessCtx = user32.NewProc("SetProcessDpiAwarenessContext")
)

func isElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func osVersion() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return "Windows"
	}
	defer k.Close()
	name, _, _ := k.GetStringValue("ProductName")
	disp, _, _ := k.GetStringValue("DisplayVersion")
	build, _, _ := k.GetStringValue("CurrentBuildNumber")
	if b := 0; build != "" {
		fmt.Sscan(build, &b)
		if b >= 22000 {
			name = strings.Replace(name, "Windows 10", "Windows 11", 1)
		}
	}
	return strings.TrimSpace(name + " " + disp + " (" + build + ")")
}

// consoleUser: who sits at the PC (the service asks the session it would work in).
func consoleUser(service bool) string {
	if !service {
		return os.Getenv("USERDOMAIN") + `\` + os.Getenv("USERNAME")
	}
	list := listSessions()
	sid, err := pickSession(list, windows.WTSGetActiveConsoleSessionId(), 0)
	if err != nil {
		return ""
	}
	for _, s := range list {
		if s.ID == sid && s.User != "" {
			return s.User
		}
	}
	return "(никто не вошёл)"
}

func currentSessionID() uint32 {
	var sid uint32
	_ = windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sid)
	return sid
}

// runElevated shows the UAC prompt for the same program. ERROR_CANCELLED means the user said no.
func runElevated(exe string, args []string) error {
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	a, _ := windows.UTF16PtrFromString(joinArgs(args))
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	return windows.ShellExecute(0, verb, file, a, dir, windows.SW_SHOWNORMAL)
}

func joinArgs(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = syscall.EscapeArg(a)
	}
	return strings.Join(q, " ")
}

func uacCancelled(err error) bool {
	return errors.Is(err, windows.ERROR_CANCELLED)
}

// startDetached runs the program again in a new console window (same rights as this process).
func startDetached(exe string, args []string) error {
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x00000010 | 0x00000200} // CREATE_NEW_CONSOLE | CREATE_NEW_PROCESS_GROUP
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// ---- keeping the PC awake ----

const (
	esSystemRequired  = 0x00000001
	esDisplayRequired = 0x00000002
	esContinuous      = 0x80000000
)

// keepAwake runs on its own OS thread: the execution state belongs to the thread that set it.
// The window version keeps the PC from sleeping while it is open; the service only while the operator works
// (and 15 minutes after). The screen stays on while the operator works, so that screenshots show something.
func (d *Desk) keepAwake(stop <-chan struct{}) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer procSetThreadExecutionState.Call(esContinuous)
	last := uint32(0)
	for {
		idle := d.idleFor()
		d.mu.Lock()
		sessions := d.st.Sessions
		d.mu.Unlock()
		active := sessions > 0 || idle < 5*time.Minute
		flags := uint32(esContinuous)
		note := "обычный режим питания"
		if !d.service || active || idle < 15*time.Minute {
			flags |= esSystemRequired
			note = "компьютер не уснёт"
		}
		if active {
			flags |= esDisplayRequired
			note = "компьютер не уснёт, экран не погаснет"
		}
		if flags != last {
			procSetThreadExecutionState.Call(uintptr(flags))
			last = flags
			d.update(func(s *DeskState) { s.Awake = note })
		}
		select {
		case <-stop:
			return
		case <-time.After(20 * time.Second):
		}
	}
}

// ---- clipboard ----

func openClipboard() error {
	for i := 0; i < 20; i++ {
		if r, _, _ := procOpenClipboard.Call(0); r != 0 {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("буфер обмена занят другой программой")
}

func clipboardGet() (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := openClipboard(); err != nil {
		return "", err
	}
	defer procCloseClipboard.Call()
	h, _, _ := procGetClipboardData.Call(13) // CF_UNICODETEXT
	if h == 0 {
		return "", nil
	}
	p, _, _ := procGlobalLock.Call(h)
	if p == 0 {
		return "", errors.New("GlobalLock failed")
	}
	defer procGlobalUnlock.Call(h)
	return windows.UTF16PtrToString((*uint16)(winPtr(p))), nil
}

func clipboardSet(s string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	u := utf16.Encode([]rune(s + "\x00"))
	if err := openClipboard(); err != nil {
		return err
	}
	defer procCloseClipboard.Call()
	procEmptyClipboard.Call()
	h, _, e := procGlobalAlloc.Call(0x0002, uintptr(len(u)*2)) // GMEM_MOVEABLE
	if h == 0 {
		return e
	}
	p, _, _ := procGlobalLock.Call(h)
	if p == 0 {
		return errors.New("GlobalLock failed")
	}
	copy(unsafe.Slice((*uint16)(winPtr(p)), len(u)), u)
	procGlobalUnlock.Call(h)
	if r, _, e := procSetClipboardData.Call(13, h); r == 0 {
		return e
	}
	return nil
}

// ---- messages to the person at the PC ----

const (
	mbOK        = 0x0
	mbYesNo     = 0x4
	mbIconInfo  = 0x40
	mbIconQuest = 0x20
	mbSetFg     = 0x10000
	mbTopmost   = 0x40000
	idYes       = 6
	idNo        = 7
	idTimeout   = 32000
)

// userSession is where screenshots, input, the clipboard and messages go.
func (d *Desk) userSession() (uint32, error) { return d.sessionFor(d.sessWant.Load()) }

func (d *Desk) sessionFor(want uint32) (uint32, error) {
	if !d.service { // the window sees only the session it runs in
		return currentSessionID(), nil
	}
	return pickSession(listSessions(), windows.WTSGetActiveConsoleSessionId(), want)
}

// sendMessage shows a message box on the user's screen; wait=true returns the answer (IDYES, IDNO, IDTIMEOUT).
func (d *Desk) sendMessage(title, text string, style uint32, timeout time.Duration, wait bool) (int, error) {
	sid, err := d.userSession()
	if err != nil {
		return 0, err
	}
	return sendMessageTo(sid, title, text, style, timeout, wait)
}

func sendMessageTo(sid uint32, title, text string, style uint32, timeout time.Duration, wait bool) (int, error) {
	t := utf16.Encode([]rune(title))
	m := utf16.Encode([]rune(text))
	if len(t) == 0 {
		t = []uint16{' '}
	}
	if len(m) == 0 {
		m = []uint16{' '}
	}
	var resp uint32
	w := uintptr(0)
	if wait {
		w = 1
	}
	r, _, e := procWTSSendMessageW.Call(0, uintptr(sid), uintptr(unsafe.Pointer(&t[0])), uintptr(len(t)*2),
		uintptr(unsafe.Pointer(&m[0])), uintptr(len(m)*2), uintptr(style|mbSetFg|mbTopmost), uintptr(timeout/time.Second), uintptr(unsafe.Pointer(&resp)), w)
	if r == 0 {
		return 0, e
	}
	return int(resp), nil
}

// ---- running a helper in the user's session (service mode) ----

// attachInputDesktop switches the calling thread to the desktop that receives input (it may be the logon or UAC desktop).
func attachInputDesktop() func() {
	runtime.LockOSThread()
	h, _, _ := procOpenInputDesktop.Call(0, 0, 0x10000000) // GENERIC_ALL
	if h == 0 {
		return func() { runtime.UnlockOSThread() }
	}
	procSetThreadDesktop.Call(h)
	return func() {
		procCloseDesktop.Call(h)
		runtime.UnlockOSThread()
	}
}

func setDPIAware() {
	if procSetProcessDpiAwarenessCtx.Find() == nil {
		procSetProcessDpiAwarenessCtx.Call(^uintptr(3)) // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 (-4)
	}
}

// inUserSession runs "mcpdesk desk-helper <args>" in the active console session with the service's (SYSTEM) token,
// so that screenshots, input and the clipboard reach the user's desktop. in/out are passed as files.
func (d *Desk) inUserSession(args []string, in []byte, timeout time.Duration) ([]byte, error) {
	sid, err := d.userSession()
	if err != nil {
		return nil, err
	}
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
	base := filepath.Join(d.srv.workDir, "helper-"+randHex(6))
	inFile, outFile := base+".in", base+".out"
	defer os.Remove(inFile)
	defer os.Remove(outFile)
	if err := os.WriteFile(inFile, in, 0o600); err != nil {
		return nil, err
	}
	cl := append([]string{d.exe, "desk-helper", "-in", inFile, "-out", outFile}, args...)
	cmdline, _ := windows.UTF16PtrFromString(joinArgs(cl))
	desk, _ := windows.UTF16PtrFromString(`winsta0\default`)
	si := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})), Desktop: desk}
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(dup, nil, cmdline, nil, nil, false, windows.CREATE_NO_WINDOW, nil, nil, &si, &pi); err != nil {
		return nil, fmt.Errorf("CreateProcessAsUser: %w", err)
	}
	defer windows.CloseHandle(pi.Thread)
	defer windows.CloseHandle(pi.Process)
	ev, _ := windows.WaitForSingleObject(pi.Process, uint32(timeout/time.Millisecond))
	if ev != windows.WAIT_OBJECT_0 {
		_ = windows.TerminateProcess(pi.Process, 1)
		return nil, errors.New("helper timed out")
	}
	var code uint32
	_ = windows.GetExitCodeProcess(pi.Process, &code)
	out, _ := os.ReadFile(outFile)
	if code != 0 {
		return nil, fmt.Errorf("helper: %s", strings.TrimSpace(string(out)))
	}
	return out, nil
}

// cmdDeskHelper is the other side of inUserSession.
func cmdDeskHelper(args []string) int {
	var in, out string
	for len(args) >= 2 && strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "-in":
			in = args[1]
		case "-out":
			out = args[1]
		}
		args = args[2:]
	}
	if out == "" || len(args) == 0 {
		return 2
	}
	data, _ := os.ReadFile(in)
	res, err := uiAction(args[0], args[1:], data)
	if err != nil {
		_ = os.WriteFile(out, []byte(err.Error()), 0o600)
		return 1
	}
	_ = os.WriteFile(out, res, 0o600)
	return 0
}

// uiAction performs a desktop operation in this process (window mode, or the helper of the service).
func uiAction(op string, args []string, in []byte) ([]byte, error) {
	setDPIAware()
	done := attachInputDesktop()
	defer done()
	switch op {
	case "screenshot":
		return screenshot(args)
	case "input":
		return runInput(in)
	case "clipget":
		s, err := clipboardGet()
		return []byte(s), err
	case "clipset":
		return nil, clipboardSet(string(in))
	case "screens":
		return []byte(screensText()), nil
	}
	return nil, errors.New("unknown helper operation")
}

// ui runs a desktop operation where the user's desktop is reachable.
func (d *Desk) ui(op string, args []string, in []byte) ([]byte, error) {
	if d.service {
		return d.inUserSession(append([]string{op}, args...), in, 60*time.Second)
	}
	type res struct {
		b   []byte
		err error
	}
	ch := make(chan res, 1)
	go func() { b, err := uiAction(op, args, in); ch <- res{b, err} }()
	select {
	case r := <-ch:
		return r.b, r.err
	case <-time.After(60 * time.Second):
		return nil, errors.New("desktop operation timed out")
	}
}

// winPtr converts memory handed out by Windows (not by Go) to a pointer.
func winPtr(u uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&u)) }
