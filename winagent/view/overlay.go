//go:build windows

package main

// A coloured frame around the screen the operator sees, so that the person at the PC always knows. The frame
// is excluded from capture (Windows 10 2004+), so it does not get in the operator's way.

import (
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procRegisterClassExW  = user32.NewProc("RegisterClassExW")
	procCreateWindowExW   = user32.NewProc("CreateWindowExW")
	procDestroyWindow     = user32.NewProc("DestroyWindow")
	procDefWindowProcW    = user32.NewProc("DefWindowProcW")
	procGetMessageW       = user32.NewProc("GetMessageW")
	procTranslateMessage  = user32.NewProc("TranslateMessage")
	procDispatchMessageW  = user32.NewProc("DispatchMessageW")
	procPostThreadMessage = user32.NewProc("PostThreadMessageW")
	procSetWindowPos      = user32.NewProc("SetWindowPos")
	procSetDisplayAff     = user32.NewProc("SetWindowDisplayAffinity")
	procSetLayeredAttr    = user32.NewProc("SetLayeredWindowAttributes")
	procCreateSolidBrush  = gdi32.NewProc("CreateSolidBrush")
	procGetCurrentThread  = kernel32.NewProc("GetCurrentThreadId")
)

const (
	wmQuit     = 0x0012
	wmUser     = 0x0400
	overlayPx  = 4
	overlayRGB = 0x002E8BFF // BGR: orange
)

type overlay struct {
	tid  uint32
	move chan display
}

func newOverlay() *overlay {
	o := &overlay{move: make(chan display, 4)}
	ready := make(chan struct{})
	go o.loop(ready)
	<-ready
	return o
}

func (o *overlay) loop(ready chan struct{}) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	t, _, _ := procGetCurrentThread.Call()
	o.tid = uint32(t)
	var hinst windows.Handle
	_ = windows.GetModuleHandleEx(0, nil, &hinst)
	cls, _ := windows.UTF16PtrFromString("mcp016viewFrame")
	brush, _, _ := procCreateSolidBrush.Call(overlayRGB)
	wc := struct {
		Size, Style                  uint32
		WndProc                      uintptr
		ClsExtra, WndExtra           int32
		Instance, Icon, Cursor, Back uintptr
		Menu, Class                  *uint16
		IconSm                       uintptr
	}{Style: 0, WndProc: syscall.NewCallback(func(h, m, w, l uintptr) uintptr {
		r, _, _ := procDefWindowProcW.Call(h, m, w, l)
		return r
	}), Instance: uintptr(hinst), Back: brush, Class: cls}
	wc.Size = uint32(unsafe.Sizeof(wc))
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	var wins [4]uintptr
	for i := range wins {
		// WS_EX_TOPMOST | TOOLWINDOW | LAYERED | TRANSPARENT | NOACTIVATE, WS_POPUP
		wins[i], _, _ = procCreateWindowExW.Call(0x8|0x80|0x80000|0x20|0x08000000, uintptr(unsafe.Pointer(cls)), 0, 0x80000000, 0, 0, 1, 1, 0, 0, uintptr(hinst), 0)
		if wins[i] != 0 {
			procSetLayeredAttr.Call(wins[i], 0, 200, 2) // LWA_ALPHA
			procSetDisplayAff.Call(wins[i], 0x11)        // WDA_EXCLUDEFROMCAPTURE
		}
	}
	close(ready)
	place := func(d display) {
		r := [4][4]int{{d.X, d.Y, d.W, overlayPx}, {d.X, d.Y + d.H - overlayPx, d.W, overlayPx}, {d.X, d.Y, overlayPx, d.H}, {d.X + d.W - overlayPx, d.Y, overlayPx, d.H}}
		for i, w := range wins {
			if w != 0 {
				// HWND_TOPMOST, SWP_NOACTIVATE | SWP_SHOWWINDOW
				procSetWindowPos.Call(w, ^uintptr(0), uintptr(r[i][0]), uintptr(r[i][1]), uintptr(r[i][2]), uintptr(r[i][3]), 0x0010|0x0040)
			}
		}
	}
	go func() { // window positions are set on this thread: wake it with a message
		for range o.move {
			procPostThreadMessage.Call(uintptr(o.tid), wmUser, 0, 0)
		}
	}()
	var m struct {
		Hwnd           uintptr
		Msg            uint32
		W, L           uintptr
		Time           uint32
		X, Y           int32
		_              uint32
	}
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		if m.Hwnd == 0 && m.Msg == wmUser {
			select {
			case d := <-o.pending():
				place(d)
			default:
			}
			continue
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	for _, w := range wins {
		if w != 0 {
			procDestroyWindow.Call(w)
		}
	}
}

var overlayNext = make(chan display, 1)

func (o *overlay) pending() chan display { return overlayNext }

// show puts the frame around display d.
func (o *overlay) show(d display) {
	select {
	case <-overlayNext:
	default:
	}
	overlayNext <- d
	select {
	case o.move <- d:
	default:
	}
}

func (o *overlay) close() {
	procPostThreadMessage.Call(uintptr(o.tid), wmQuit, 0, 0)
}
