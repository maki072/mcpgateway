//go:build windows

package main

// Windows bits: the keyboard hook that sends Win, Alt+Tab and the like to the remote PC while its screen
// has the focus, and notices (a tray balloon and a flashing taskbar button).

import (
	"fmt"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	pSetHook = user32.NewProc("SetWindowsHookExW")
	pUnhook  = user32.NewProc("UnhookWindowsHookEx")
	pNextHk  = user32.NewProc("CallNextHookEx")
	pFgWnd   = user32.NewProc("GetForegroundWindow")
	pKeySt   = user32.NewProc("GetAsyncKeyState")
	pFlash   = user32.NewProc("FlashWindowEx")
	pMsgBox  = user32.NewProc("MessageBoxW")
	pLoadIco = user32.NewProc("LoadIconW")
	pNotify  = shell32.NewProc("Shell_NotifyIconW")
)

var (
	capture   atomic.Bool
	hook      uintptr
	hookWnd   uintptr
	swallowed = map[uint32]bool{}
	hookCB    = windows.NewCallback(hookProc)
)

type kbdLL struct {
	VK, Scan, Flags, Time uint32
	Extra                 uintptr
}

func installHook(hwnd uintptr) {
	hookWnd = hwnd
	h, _, _ := pSetHook.Call(13 /* WH_KEYBOARD_LL */, hookCB, 0, 0)
	hook = h
}

func removeHook() {
	if hook != 0 {
		pUnhook.Call(hook)
	}
}

func keyDown(vk uintptr) bool {
	r, _, _ := pKeySt.Call(vk)
	return r&0x8000 != 0
}

// hookProc runs on the window's thread (it has the message loop), so it may touch swallowed freely.
func hookProc(code int, wp, lp uintptr) uintptr {
	if code == 0 {
		k := *(**kbdLL)(unsafe.Pointer(&lp))
		down := wp == 0x100 || wp == 0x104
		if !down && swallowed[k.VK] { // the key went down while captured: its release goes there too
			delete(swallowed, k.VK)
			sendKey(keyName(k.VK), false)
			return 1
		}
		if down && capture.Load() {
			if fg, _, _ := pFgWnd.Call(); fg == hookWnd {
				alt := k.Flags&0x20 != 0
				ctrl := keyDown(0x11)
				name := ""
				switch k.VK {
				case 0x5B, 0x5C, 0x2C: // Win, PrintScreen
					name = keyName(k.VK)
				case 0x09, 0x73: // Alt+Tab, Alt+F4
					if alt {
						name = keyName(k.VK)
					}
				case 0x1B: // Alt+Esc, Ctrl+Esc
					if alt || ctrl {
						name = keyName(k.VK)
					}
				}
				if name != "" {
					swallowed[k.VK] = true
					sendKey(name, true)
					return 1
				}
			}
		}
	}
	r, _, _ := pNextHk.Call(0, uintptr(code), wp, lp)
	return r
}

func keyName(vk uint32) string {
	return map[uint32]string{0x5B: "MetaLeft", 0x5C: "MetaRight", 0x2C: "PrintScreen", 0x09: "Tab", 0x73: "F4", 0x1B: "Escape"}[vk]
}

func sendKey(name string, down bool) {
	js := fmt.Sprintf("window.opKey && window.opKey(%q, %v)", name, down)
	wv.Dispatch(func() { wv.Eval(js) })
}

// ---- notices ----

type notifyIconData struct {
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

var (
	trayMu  sync.Mutex
	trayOn  bool
	trayWnd uintptr
)

func fill(dst []uint16, s string) {
	u, _ := windows.UTF16FromString(s)
	if len(u) > len(dst) {
		u = u[:len(dst)-1]
		u = append(u, 0)
	}
	copy(dst, u)
}

// trayIcon adds the icon if it is not there yet (trayMu held) and returns its description.
func trayIcon(hwnd uintptr) notifyIconData {
	d := notifyIconData{HWnd: hwnd, UID: 1, HIcon: ownIcon(), UFlags: 0x1 | 0x2 | 0x4, UCallbackMessage: wmTray} // message, icon, tip
	d.CbSize = uint32(unsafe.Sizeof(d))
	fill(d.SzTip[:], mainTitle)
	if !trayOn {
		pNotify.Call(0, uintptr(unsafe.Pointer(&d)))
		trayOn, trayWnd = true, hwnd
	}
	return d
}

func addTray(hwnd uintptr) {
	trayMu.Lock()
	defer trayMu.Unlock()
	trayIcon(hwnd)
}

func notify(hwnd uintptr, title, text string) {
	trayMu.Lock()
	defer trayMu.Unlock()
	d := trayIcon(hwnd)
	d.UFlags |= 0x10 // NIF_INFO
	fill(d.SzInfoTitle[:], title)
	fill(d.SzInfo[:], text)
	d.DwInfoFlags = 1 // NIIF_INFO
	pNotify.Call(1, uintptr(unsafe.Pointer(&d)))
	if fg, _, _ := pFgWnd.Call(); fg != hwnd {
		fw := struct {
			Size  uint32
			Hwnd  uintptr
			Flags uint32
			Count uint32
			Time  uint32
		}{Hwnd: hwnd, Flags: 0x3 | 0xC, Count: 5} // FLASHW_ALL | FLASHW_TIMERNOFG
		fw.Size = uint32(unsafe.Sizeof(fw))
		pFlash.Call(uintptr(unsafe.Pointer(&fw)))
	}
}

func removeTray() {
	trayMu.Lock()
	defer trayMu.Unlock()
	if trayOn {
		d := notifyIconData{HWnd: trayWnd, UID: 1}
		d.CbSize = uint32(unsafe.Sizeof(d))
		pNotify.Call(2, uintptr(unsafe.Pointer(&d)))
		trayOn = false
	}
}

func msgBox(title, text string) {
	t, _ := windows.UTF16PtrFromString(title)
	m, _ := windows.UTF16PtrFromString(text)
	pMsgBox.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), 0x30)
}
