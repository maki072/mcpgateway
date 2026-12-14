//go:build windows

package main

// Minimal COM plumbing for Media Foundation and DXGI without cgo: vtable calls through syscall.SyscallN.

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ole32           = windows.NewLazySystemDLL("ole32.dll")
	procCoInit      = ole32.NewProc("CoInitializeEx")
	procCoUninit    = ole32.NewProc("CoUninitialize")
	procCoTaskFree  = ole32.NewProc("CoTaskMemFree")
	user32          = windows.NewLazySystemDLL("user32.dll")
	kernel32        = windows.NewLazySystemDLL("kernel32.dll")
	gdi32           = windows.NewLazySystemDLL("gdi32.dll")
	procSetDPICtx   = user32.NewProc("SetProcessDpiAwarenessContext")
	procOpenInputDk = user32.NewProc("OpenInputDesktop")
	procSetThreadDk = user32.NewProc("SetThreadDesktop")
	procCloseDk     = user32.NewProc("CloseDesktop")
	procGetUOInfo   = user32.NewProc("GetUserObjectInformationW")
	procGetThreadDk = user32.NewProc("GetThreadDesktop")
)

// ptrAt converts memory handed out by Windows (not by Go) to a pointer.
func ptrAt(u uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&u)) }

// comCall calls method idx of the COM object obj.
func comCall(obj uintptr, idx int, args ...uintptr) uintptr {
	vtbl := *(*uintptr)(ptrAt(obj))
	fn := *(*uintptr)(ptrAt(vtbl + uintptr(idx)*unsafe.Sizeof(uintptr(0))))
	a := make([]uintptr, 0, len(args)+1)
	a = append(a, obj)
	a = append(a, args...)
	r, _, _ := syscall.SyscallN(fn, a...)
	return r
}

func release(obj uintptr) {
	if obj != 0 {
		comCall(obj, 2)
	}
}

func queryInterface(obj uintptr, iid *windows.GUID) (uintptr, error) {
	var out uintptr
	if hr := comCall(obj, 0, uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&out))); failed(hr) {
		return 0, hrErr("QueryInterface", hr)
	}
	return out, nil
}

func failed(hr uintptr) bool { return int32(hr) < 0 }

type hresult struct {
	op string
	hr uint32
}

func (e hresult) Error() string { return fmt.Sprintf("%s: 0x%08X", e.op, e.hr) }

func hrErr(op string, hr uintptr) error { return hresult{op, uint32(hr)} }

func isHR(err error, hr uint32) bool {
	e, ok := err.(hresult)
	return ok && e.hr == hr
}

func mustGUID(s string) windows.GUID {
	g, err := windows.GUIDFromString(s)
	if err != nil {
		panic(err)
	}
	return g
}

// comThread locks the goroutine to its OS thread and initialises COM (multithreaded) on it.
func comThread() func() {
	runtime.LockOSThread()
	procCoInit.Call(0, 0)
	return func() {
		procCoUninit.Call()
		runtime.UnlockOSThread()
	}
}

func setDPIAware() {
	if procSetDPICtx.Find() == nil {
		procSetDPICtx.Call(^uintptr(3)) // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 (-4)
	}
}

// desktopName is the name of a desktop handle ("Default", "Winlogon", "Screen-saver").
func desktopName(h uintptr) string {
	var buf [64]uint16
	var n uint32
	if r, _, _ := procGetUOInfo.Call(h, 2, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)*2), uintptr(unsafe.Pointer(&n))); r == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:])
}

// inputDesktopName is the desktop that receives input now (the UAC prompt and the lock screen are "Winlogon").
func inputDesktopName() string {
	h, _, _ := procOpenInputDk.Call(0, 0, 0x0001) // DESKTOP_READOBJECTS
	if h == 0 {
		return ""
	}
	defer procCloseDk.Call(h)
	return desktopName(h)
}

// followInputDesktop switches the calling (locked) thread to the input desktop when it changed; it returns its name.
// A thread can switch only while it owns no windows or hooks: capture and input threads own none.
func followInputDesktop(cur string) string {
	h, _, _ := procOpenInputDk.Call(0, 0, 0x10000000) // GENERIC_ALL
	if h == 0 {
		return cur
	}
	name := desktopName(h)
	if name == cur {
		procCloseDk.Call(h)
		return cur
	}
	if r, _, _ := procSetThreadDk.Call(h); r == 0 {
		procCloseDk.Call(h)
		return cur
	}
	// the previous handle stays open: a thread desktop must not be closed while in use, and switches are rare
	return name
}
