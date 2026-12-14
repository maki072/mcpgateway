package main

// Tray icon of mcp016desk and the "answer the operator" window. The window version runs it inside its own
// process; with the service, the service starts "desk-tray" in the user's session with the user's own rights
// (nothing privileged draws on the desktop), and answers go back through public\cmd.txt like the window's.

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// trayHost is what the icon needs from whoever runs it.
type trayHost struct {
	title string                     // no server name in the hidden version: built with conf.wrap
	state func() (string, []logLine) // short state for the tooltip, and the log (chat lines are in it)
	send  func(text string) error
	open  func() // show the program's window
}

var (
	shell32                         = windows.NewLazySystemDLL("shell32.dll")
	procShellNotifyIconW            = shell32.NewProc("Shell_NotifyIconW")
	procExtractIconExW              = shell32.NewProc("ExtractIconExW")
	procRegisterClassExW            = user32.NewProc("RegisterClassExW")
	procCreateWindowExW             = user32.NewProc("CreateWindowExW")
	procDefWindowProcW              = user32.NewProc("DefWindowProcW")
	procDestroyWindow               = user32.NewProc("DestroyWindow")
	procPostQuitMessage             = user32.NewProc("PostQuitMessage")
	procPostMessageW                = user32.NewProc("PostMessageW")
	procSendMessageW                = user32.NewProc("SendMessageW")
	procGetMessageW                 = user32.NewProc("GetMessageW")
	procTranslateMessage            = user32.NewProc("TranslateMessage")
	procDispatchMessageW            = user32.NewProc("DispatchMessageW")
	procIsDialogMessageW            = user32.NewProc("IsDialogMessageW")
	procSetTimer                    = user32.NewProc("SetTimer")
	procShowWindow                  = user32.NewProc("ShowWindow")
	procSetForegroundWindow         = user32.NewProc("SetForegroundWindow")
	procGetForegroundWindow         = user32.NewProc("GetForegroundWindow")
	procSetFocus                    = user32.NewProc("SetFocus")
	procSetWindowTextW              = user32.NewProc("SetWindowTextW")
	procGetWindowTextW              = user32.NewProc("GetWindowTextW")
	procCreatePopupMenu             = user32.NewProc("CreatePopupMenu")
	procAppendMenuW                 = user32.NewProc("AppendMenuW")
	procTrackPopupMenu              = user32.NewProc("TrackPopupMenu")
	procDestroyMenu                 = user32.NewProc("DestroyMenu")
	procGetCursorPos                = user32.NewProc("GetCursorPos")
	procRegisterWindowMessageW      = user32.NewProc("RegisterWindowMessageW")
	procChangeWindowMessageFilterEx = user32.NewProc("ChangeWindowMessageFilterEx")
	procGetKeyState                 = user32.NewProc("GetKeyState")
	procGetDpiForSystem             = user32.NewProc("GetDpiForSystem")
	procSetThreadDpiAwarenessCtx    = user32.NewProc("SetThreadDpiAwarenessContext")
	procGetSysColorBrush            = user32.NewProc("GetSysColorBrush")
	procLoadCursorW                 = user32.NewProc("LoadCursorW")
	procCreateFontW                 = gdi32.NewProc("CreateFontW")
)

type wndClassEx struct {
	Size, Style                        uint32
	WndProc                            uintptr
	ClsExtra, WndExtra                 int32
	Instance, Icon, Cursor, Background uintptr
	MenuName, ClassName                *uint16
	IconSm                             uintptr
}

type winMsg struct {
	Hwnd           uintptr
	Message        uint32
	WParam, LParam uintptr
	Time           uint32
	X, Y           int32
}

type notifyIcon struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         windows.GUID
	HBalloonIcon     uintptr
}

const (
	wmDestroy       = 0x0002
	wmClose         = 0x0010
	wmSetFont       = 0x0030
	wmKeyDown       = 0x0100
	wmCommand       = 0x0111
	wmTimer         = 0x0113
	wmLButtonUp     = 0x0202
	wmRButtonUp     = 0x0205
	wmTray          = 0x8001 // WM_APP+1
	ninBalloonClick = 0x0405

	idSend  = 1 // IDOK
	idLater = 2 // IDCANCEL
)

// tray lives on one locked thread; only one runs in a process, and one per user session (a named mutex).
type tray struct {
	h              trayHost
	dpi            int
	wnd, icon      uintptr
	font           uintptr
	tip            string
	seen           time.Time // newest operator message already offered
	taskbarCreated uint32

	popup, msgBox, input, hint uintptr
	shown                      []string // operator messages in the open popup
}

var (
	trayMu   sync.Mutex // one tray at a time in the process: the window procedures use cur
	cur      *tray
	trayOnce sync.Once
)

func u16(s string) *uint16 {
	p, _ := windows.UTF16PtrFromString(strings.ReplaceAll(s, "\x00", ""))
	return p
}

func putU16(dst []uint16, s string) {
	u, _ := windows.UTF16FromString(strings.ReplaceAll(s, "\x00", ""))
	if len(u) > len(dst) {
		u = append(u[:len(dst)-1], 0)
	}
	copy(dst, u)
}

func (t *tray) px(v int) uintptr { return uintptr(v * t.dpi / 96) }

// runTray shows the icon until ctx ends. It waits while another process of this session shows it
// (a window version that has the link, say), and takes over when that one goes.
func runTray(ctx context.Context, h trayHost) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	m, err := windows.CreateMutex(nil, false, u16(`Local\mcp016desk-tray`))
	if m == 0 {
		return
	}
	_ = err // "already exists" is the usual case
	defer windows.CloseHandle(m)
	for {
		ev, _ := windows.WaitForSingleObject(m, 500)
		if ev == windows.WAIT_OBJECT_0 || ev == windows.WAIT_ABANDONED {
			break
		}
		if ctx.Err() != nil || ev == windows.WAIT_FAILED {
			return
		}
	}
	defer windows.ReleaseMutex(m)

	trayMu.Lock()
	defer trayMu.Unlock()
	t := &tray{h: h}
	if err := t.create(); err != nil {
		return
	}
	defer t.destroy()
	done := make(chan struct{})
	defer close(done)
	wnd := t.wnd
	go func() {
		select {
		case <-ctx.Done():
			procPostMessageW.Call(wnd, wmClose, 0, 0)
		case <-done:
		}
	}()
	t.loop()
}

func registerTrayClasses() {
	cursor, _, _ := procLoadCursorW.Call(0, 32512) // IDC_ARROW
	face, _, _ := procGetSysColorBrush.Call(15)    // COLOR_BTNFACE
	for name, proc := range map[string]uintptr{"mcp016deskTray": windows.NewCallback(trayProc), "mcp016deskReply": windows.NewCallback(replyProc)} {
		c := wndClassEx{WndProc: proc, ClassName: u16(name), Cursor: cursor, Background: face}
		c.Size = uint32(unsafe.Sizeof(c))
		procRegisterClassExW.Call(uintptr(unsafe.Pointer(&c)))
	}
}

func (t *tray) create() error {
	if procSetThreadDpiAwarenessCtx.Find() == nil {
		procSetThreadDpiAwarenessCtx.Call(^uintptr(3)) // per monitor v2, this thread only
	}
	t.dpi = 96
	if procGetDpiForSystem.Find() == nil {
		if d, _, _ := procGetDpiForSystem.Call(); d >= 96 {
			t.dpi = int(d)
		}
	}
	trayOnce.Do(registerTrayClasses)
	cur = t
	t.wnd, _, _ = procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(u16("mcp016deskTray"))), uintptr(unsafe.Pointer(u16(t.h.title))), 0, 0, 0, 0, 0, 0, 0, 0, 0)
	if t.wnd == 0 {
		return errors.New("no tray window")
	}
	exe := u16(selfExe())
	procExtractIconExW.Call(uintptr(unsafe.Pointer(exe)), 0, 0, uintptr(unsafe.Pointer(&t.icon)), 1)
	t.font, _, _ = procCreateFontW.Call(uintptr(-int(t.px(14))), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, uintptr(unsafe.Pointer(u16("Segoe UI"))))
	r, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(u16("TaskbarCreated"))))
	t.taskbarCreated = uint32(r)
	// an elevated window version: let the taskbar (normal rights) talk to the icon
	if procChangeWindowMessageFilterEx.Find() == nil {
		procChangeWindowMessageFilterEx.Call(t.wnd, wmTray, 1, 0)
		procChangeWindowMessageFilterEx.Call(t.wnd, uintptr(t.taskbarCreated), 1, 0)
	}
	// what is in the log already is old news
	_, logs := t.h.state()
	for _, l := range logs {
		if l.Kind == "chat-op" && l.T.After(t.seen) {
			t.seen = l.T
		}
	}
	t.addIcon()
	procSetTimer.Call(t.wnd, 1, 1000, 0)
	return nil
}

func (t *tray) iconData() notifyIcon {
	d := notifyIcon{HWnd: t.wnd, UID: 1, UFlags: 0x1 | 0x2 | 0x4, UCallbackMessage: wmTray, HIcon: t.icon} // message, icon, tip
	d.CbSize = uint32(unsafe.Sizeof(d))
	putU16(d.SzTip[:], t.tip)
	return d
}

func (t *tray) addIcon() {
	state, _ := t.h.state()
	t.tip = t.h.title + "\n" + state
	d := t.iconData()
	procShellNotifyIconW.Call(0, uintptr(unsafe.Pointer(&d))) // NIM_ADD
}

func (t *tray) destroy() {
	if t.popup != 0 {
		procDestroyWindow.Call(t.popup)
	}
	d := t.iconData()
	procShellNotifyIconW.Call(2, uintptr(unsafe.Pointer(&d))) // NIM_DELETE
	cur = nil
}

func (t *tray) loop() {
	var m winMsg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			return
		}
		if t.popup != 0 && m.Message == wmKeyDown && (m.Hwnd == t.input || m.Hwnd == t.msgBox) {
			shift, _, _ := procGetKeyState.Call(0x10)
			switch {
			case m.WParam == 0x1B: // Esc
				t.closePopup()
				continue
			case m.WParam == 0x0D && shift&0x8000 == 0: // Enter sends, Shift+Enter is a new line
				t.sendReply()
				continue
			}
		}
		if t.popup != 0 {
			if ok, _, _ := procIsDialogMessageW.Call(t.popup, uintptr(unsafe.Pointer(&m))); ok != 0 {
				continue
			}
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

// poll: the tooltip follows the state, and a new operator message opens the answer window.
func (t *tray) poll() {
	state, logs := t.h.state()
	if tip := t.h.title + "\n" + state; tip != t.tip {
		t.tip = tip
		d := t.iconData()
		procShellNotifyIconW.Call(1, uintptr(unsafe.Pointer(&d))) // NIM_MODIFY
	}
	fresh := newChat(logs, t.seen)
	if len(fresh) == 0 {
		return
	}
	t.seen = fresh[len(fresh)-1].T
	// the program's own window is in front: the chat is already on the screen there
	if fg, _, _ := procGetForegroundWindow.Call(); fg != 0 {
		if con, _, _ := procGetConsoleWindow.Call(); con == fg {
			return
		}
	}
	var text []string
	for _, l := range fresh {
		text = append(text, l.T.Format("15:04")+"  "+l.Text)
	}
	t.showPopup(text...)
}

// newChat: operator messages newer than after, oldest first.
func newChat(logs []logLine, after time.Time) []logLine {
	var out []logLine
	for _, l := range logs {
		if l.Kind == "chat-op" && l.T.After(after) {
			out = append(out, l)
		}
	}
	return out
}

func (t *tray) control(class, text string, style, exStyle uintptr, x, y, w, h, id int) uintptr {
	c, _, _ := procCreateWindowExW.Call(exStyle, uintptr(unsafe.Pointer(u16(class))), uintptr(unsafe.Pointer(u16(text))),
		0x40000000|0x10000000|style, t.px(x), t.px(y), t.px(w), t.px(h), t.popup, uintptr(id), 0, 0) // WS_CHILD|WS_VISIBLE
	procSendMessageW.Call(c, wmSetFont, t.font, 1)
	return c
}

func (t *tray) showPopup(messages ...string) {
	t.shown = append(t.shown, messages...)
	if len(t.shown) > 20 {
		t.shown = t.shown[len(t.shown)-20:]
	}
	if t.popup == 0 {
		sw, _, _ := procGetSystemMetrics.Call(0)
		sh, _, _ := procGetSystemMetrics.Call(1)
		w, h := t.px(460), t.px(330)
		t.popup, _, _ = procCreateWindowExW.Call(0x8|0x00010000, // topmost, tab moves between controls
			uintptr(unsafe.Pointer(u16("mcp016deskReply"))), uintptr(unsafe.Pointer(u16(t.h.title))),
			0x00C00000|0x00080000|0x00020000, // caption, system menu, minimize
			sw-w-t.px(16), sh-h-t.px(64), w, h, 0, 0, 0, 0)
		if t.popup == 0 {
			return
		}
		if t.icon != 0 {
			procSendMessageW.Call(t.popup, 0x80, 0, t.icon) // WM_SETICON small
		}
		// read-only and multiline, with a scroll bar
		t.msgBox = t.control("EDIT", "", 0x0004|0x0800|0x00200000, 0x200, 12, 10, 420, 130, 100)
		t.control("STATIC", "Ваш ответ (Enter — отправить):", 0, 0, 12, 148, 420, 20, 101)
		t.input = t.control("EDIT", "", 0x0004|0x0040|0x00010000, 0x200, 12, 170, 420, 62, 102)
		procSendMessageW.Call(t.input, 0xC5, 1000, 0) // EM_LIMITTEXT
		t.hint = t.control("STATIC", "", 0, 0, 12, 252, 180, 36, 103)
		t.control("BUTTON", "Ответить", 0x0001|0x00010000, 0, 200, 244, 120, 32, idSend)
		t.control("BUTTON", "Позже", 0x00010000, 0, 328, 244, 104, 32, idLater)
	}
	body := "Напишите оператору — он увидит сообщение у себя."
	if len(t.shown) > 0 {
		body = strings.ReplaceAll(strings.ReplaceAll(strings.Join(t.shown, "\n\n"), "\r", ""), "\n", "\r\n")
	}
	procSetWindowTextW.Call(t.msgBox, uintptr(unsafe.Pointer(u16(body))))
	procSendMessageW.Call(t.msgBox, 0xB1, 1<<30, 1<<30) // EM_SETSEL at the end
	procSendMessageW.Call(t.msgBox, 0xB7, 0, 0)         // EM_SCROLLCARET
	procShowWindow.Call(t.popup, 9)                     // SW_RESTORE
	procSetForegroundWindow.Call(t.popup)
	procSetFocus.Call(t.input)
	flashWindow(t.popup)
}

func (t *tray) closePopup() {
	if t.popup != 0 {
		procDestroyWindow.Call(t.popup)
		t.popup, t.msgBox, t.input, t.hint, t.shown = 0, 0, 0, 0, nil
	}
}

func (t *tray) sendReply() {
	buf := make([]uint16, 1100)
	n, _, _ := procGetWindowTextW.Call(t.input, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	text := strings.TrimSpace(strings.ReplaceAll(windows.UTF16ToString(buf[:n]), "\r", ""))
	if text == "" {
		procSetFocus.Call(t.input)
		return
	}
	if err := t.h.send(text); err != nil {
		procSetWindowTextW.Call(t.hint, uintptr(unsafe.Pointer(u16(err.Error()))))
		return
	}
	t.closePopup()
}

func (t *tray) menu() {
	m, _, _ := procCreatePopupMenu.Call()
	defer procDestroyMenu.Call(m)
	procAppendMenuW.Call(m, 0, 10, uintptr(unsafe.Pointer(u16("Открыть программу"))))
	procAppendMenuW.Call(m, 0, 11, uintptr(unsafe.Pointer(u16("Написать оператору…"))))
	var pt struct{ X, Y int32 }
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForegroundWindow.Call(t.wnd)                                                             // so that a click elsewhere closes the menu
	r, _, _ := procTrackPopupMenu.Call(m, 0x0100|0x0002, uintptr(pt.X), uintptr(pt.Y), 0, t.wnd, 0) // return the id, right button
	switch r {
	case 10:
		t.h.open()
	case 11:
		t.showPopup()
	}
}

func trayProc(hwnd, msg, wp, lp uintptr) uintptr {
	t := cur
	if t != nil {
		switch uint32(msg) {
		case wmTimer:
			t.poll()
			return 0
		case wmTray:
			switch lp & 0xffff {
			case wmLButtonUp:
				if t.popup != 0 {
					t.showPopup()
				} else {
					t.h.open()
				}
			case wmRButtonUp:
				t.menu()
			case ninBalloonClick:
				t.showPopup()
			}
			return 0
		case t.taskbarCreated: // Explorer restarted
			t.addIcon()
			return 0
		case wmClose:
			procPostQuitMessage.Call(0)
			return 0
		}
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, msg, wp, lp)
	return r
}

func replyProc(hwnd, msg, wp, lp uintptr) uintptr {
	if t := cur; t != nil && hwnd == t.popup {
		switch uint32(msg) {
		case wmCommand:
			switch wp & 0xffff {
			case idSend:
				t.sendReply()
				return 0
			case idLater:
				t.closePopup()
				return 0
			}
		case wmClose:
			t.closePopup()
			return 0
		}
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, msg, wp, lp)
	return r
}

func flashWindow(hw uintptr) {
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

// ---- who runs the icon ----

func trayTitle(c *DeskConf) string { return "Удалённая помощь" + c.wrap(" — ", "") }

func trayState(st DeskState) string {
	s := "нет связи"
	switch {
	case st.Link == linkOnline && st.Paused:
		s = "доступ приостановлен"
	case st.Link == linkOnline && st.Sessions > 0:
		s = "оператор работает"
	case st.Link == linkOnline:
		s = "подключено"
	}
	if st.ID > 0 {
		s = "ID " + formatID(st.ID) + " · " + s
	}
	return s
}

// windowTray: the icon of the window version, which holds the link itself.
func (d *Desk) windowTray(ctx context.Context) {
	runTray(ctx, trayHost{
		title: trayTitle(d.conf),
		state: func() (string, []logLine) { st, logs := d.snapshot(); return trayState(st), logs },
		send:  func(text string) error { return d.sendChat(text, false) },
		open: func() {
			if hw, _, _ := procGetConsoleWindow.Call(); hw != 0 {
				procShowWindow.Call(hw, 9)
				procSetForegroundWindow.Call(hw)
			}
		},
	})
}

// cmdDeskTray: the icon beside a service, in the signed-in user's session with that user's rights.
func cmdDeskTray(conf *DeskConf) error {
	runTray(context.Background(), trayHost{
		title: trayTitle(conf),
		state: func() (string, []logLine) {
			ss, ok := readServiceStatus()
			if !ok {
				return "служба не отвечает", nil
			}
			return trayState(ss.DeskState), ss.Log
		},
		send: func(text string) error {
			if ss, ok := readServiceStatus(); !ok || ss.Link != linkOnline {
				return errors.New("нет связи с сервером, сообщение не отправлено")
			}
			if err := sendServiceCmd("chat " + strings.ReplaceAll(text, "\n", " ")); err != nil {
				return fmt.Errorf("служба не принимает сообщения: %w", err)
			}
			return nil
		},
		open: func() { _ = startDetached(selfExe(), []string{"desk"}) },
	})
	return nil
}
