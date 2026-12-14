//go:build windows

package main

// The main window's tray icon: closing the window hides it there, so chat notices keep coming; "Выход" in
// the icon's menu ends the program. Screen windows (-url /ui/view…) have no icon of their own.

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	pSetWndLong  = user32.NewProc("SetWindowLongPtrW")
	pCallWndProc = user32.NewProc("CallWindowProcW")
	pShowWnd     = user32.NewProc("ShowWindow")
	pSetFg       = user32.NewProc("SetForegroundWindow")
	pFindWnd     = user32.NewProc("FindWindowW")
	pDestroyWnd  = user32.NewProc("DestroyWindow")
	pMenuNew     = user32.NewProc("CreatePopupMenu")
	pMenuAdd     = user32.NewProc("AppendMenuW")
	pMenuTrack   = user32.NewProc("TrackPopupMenu")
	pMenuDel     = user32.NewProc("DestroyMenu")
	pCursorPos   = user32.NewProc("GetCursorPos")
	pRegMsg      = user32.NewProc("RegisterWindowMessageW")
	pExtractIcon = shell32.NewProc("ExtractIconExW")
)

const (
	wmClose   = 0x0010
	wmTray    = 0x8001 // WM_APP+1
	mainTitle = "mcp016 — оператор"
)

var (
	oldProc        uintptr
	appIcon        uintptr
	taskbarCreated uint32
)

// alreadyRunning brings the running main window up (it may be hidden in the tray); true = leave this start.
func alreadyRunning() bool {
	name, _ := windows.UTF16PtrFromString(`Local\mcp016op-main`)
	_, err := windows.CreateMutex(nil, false, name) // kept for the life of the process
	if err != windows.ERROR_ALREADY_EXISTS {
		return false
	}
	title, _ := windows.UTF16PtrFromString(mainTitle)
	w, _, _ := pFindWnd.Call(0, uintptr(unsafe.Pointer(title)))
	if w == 0 {
		return false
	}
	showMain(w)
	return true
}

func showMain(hwnd uintptr) {
	pShowWnd.Call(hwnd, 5) // SW_SHOW
	pShowWnd.Call(hwnd, 9) // SW_RESTORE
	pSetFg.Call(hwnd)
}

func ownIcon() uintptr {
	if appIcon == 0 {
		if exe, err := os.Executable(); err == nil {
			p, _ := windows.UTF16PtrFromString(exe)
			pExtractIcon.Call(uintptr(unsafe.Pointer(p)), 0, 0, uintptr(unsafe.Pointer(&appIcon)), 1)
		}
		if appIcon == 0 {
			appIcon, _, _ = pLoadIco.Call(0, 32512) // IDI_APPLICATION
		}
	}
	return appIcon
}

// keepInTray puts the icon up and takes over the window's closing.
func keepInTray(hwnd uintptr) {
	addTray(hwnd)
	s, _ := windows.UTF16PtrFromString("TaskbarCreated")
	r, _, _ := pRegMsg.Call(uintptr(unsafe.Pointer(s)))
	taskbarCreated = uint32(r)
	oldProc, _, _ = pSetWndLong.Call(hwnd, ^uintptr(3) /* GWLP_WNDPROC */, windows.NewCallback(mainProc))
}

func mainProc(hwnd, msg, wp, lp uintptr) uintptr {
	switch uint32(msg) {
	case wmClose:
		pShowWnd.Call(hwnd, 0) // SW_HIDE
		return 0
	case wmTray:
		switch lp & 0xffff {
		case 0x0202, 0x0405: // click on the icon or on a notice
			showMain(hwnd)
		case 0x0205: // right button
			trayMenu(hwnd)
		}
		return 0
	case taskbarCreated: // Explorer restarted
		trayMu.Lock()
		trayOn = false
		trayMu.Unlock()
		addTray(hwnd)
	}
	r, _, _ := pCallWndProc.Call(oldProc, hwnd, msg, wp, lp)
	return r
}

func trayMenu(hwnd uintptr) {
	m, _, _ := pMenuNew.Call()
	defer pMenuDel.Call(m)
	for id, text := range []string{"Открыть", "Выход"} {
		p, _ := windows.UTF16PtrFromString(text)
		pMenuAdd.Call(m, 0, uintptr(id+1), uintptr(unsafe.Pointer(p)))
	}
	var pt struct{ X, Y int32 }
	pCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	pSetFg.Call(hwnd)
	switch r, _, _ := pMenuTrack.Call(m, 0x0100|0x0002, uintptr(pt.X), uintptr(pt.Y), 0, hwnd, 0); r {
	case 1:
		showMain(hwnd)
	case 2:
		pDestroyWnd.Call(hwnd)
	}
}
