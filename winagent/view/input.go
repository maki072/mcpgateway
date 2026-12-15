//go:build windows

package main

// Mouse and keyboard from the operator: SendInput with absolute coordinates over the virtual desktop and
// keyboard scan codes (the PC's own layout applies, as on a real keyboard). Keys still held when the
// session ends are released. Ctrl+Alt+Del goes through SendSAS (service only).

import (
	"encoding/binary"
	"errors"
	"os"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procSendInput      = user32.NewProc("SendInput")
	procGetCursorInfo  = user32.NewProc("GetCursorInfo")
	procGetIconInfo    = user32.NewProc("GetIconInfo")
	procDrawIconEx     = user32.NewProc("DrawIconEx")
	procGetObjectW     = gdi32.NewProc("GetObjectW")
	procGetClipSeq     = user32.NewProc("GetClipboardSequenceNumber")
	procOpenClipboard  = user32.NewProc("OpenClipboard")
	procCloseClipboard = user32.NewProc("CloseClipboard")
	procEmptyClipboard = user32.NewProc("EmptyClipboard")
	procGetClipData    = user32.NewProc("GetClipboardData")
	procSetClipData    = user32.NewProc("SetClipboardData")
	procGlobalAlloc    = kernel32.NewProc("GlobalAlloc")
	procGlobalLock     = kernel32.NewProc("GlobalLock")
	procGlobalUnlock   = kernel32.NewProc("GlobalUnlock")
	procGlobalSize     = kernel32.NewProc("GlobalSize")
)

const (
	inMouse    = 0
	inKeyboard = 1

	meMove     = 0x0001
	meLDown    = 0x0002
	meLUp      = 0x0004
	meRDown    = 0x0008
	meRUp      = 0x0010
	meMDown    = 0x0020
	meMUp      = 0x0040
	meXDown    = 0x0080
	meXUp      = 0x0100
	meWheel    = 0x0800
	meHWheel   = 0x1000
	meVirtDesk = 0x4000
	meAbsolute = 0x8000

	keExtended = 0x0001
	keUp       = 0x0002
	keUnicode  = 0x0004
	keScan     = 0x0008
)

// winInput is the INPUT structure on 64-bit Windows (40 bytes).
type winInput struct {
	Type uint32
	_    uint32
	U    [32]byte
}

func mouseInput(dx, dy int32, data, flags uint32) winInput {
	in := winInput{Type: inMouse}
	binary.LittleEndian.PutUint32(in.U[0:], uint32(dx))
	binary.LittleEndian.PutUint32(in.U[4:], uint32(dy))
	binary.LittleEndian.PutUint32(in.U[8:], data)
	binary.LittleEndian.PutUint32(in.U[12:], flags)
	return in
}

func keyInput(vk, scan uint16, flags uint32) winInput {
	in := winInput{Type: inKeyboard}
	binary.LittleEndian.PutUint16(in.U[0:], vk)
	binary.LittleEndian.PutUint16(in.U[2:], scan)
	binary.LittleEndian.PutUint32(in.U[4:], flags)
	return in
}

func sendInputs(ins ...winInput) {
	if len(ins) == 0 {
		return
	}
	procSendInput.Call(uintptr(len(ins)), uintptr(unsafe.Pointer(&ins[0])), unsafe.Sizeof(ins[0]))
}

// injector runs input on its own thread that follows the input desktop (UAC prompt, lock screen).
type injector struct {
	ch     chan func()
	mu     sync.Mutex
	held   map[uint32]bool // scan | ext<<16
	mouse  map[uint32]bool // buttons down (up flags)
	geom   func() (display, float64)
	lastX  int32
	lastY  int32
}

func newInjector(geom func() (display, float64)) *injector {
	j := &injector{ch: make(chan func(), 256), held: map[uint32]bool{}, mouse: map[uint32]bool{}, geom: geom}
	go j.loop()
	return j
}

func (j *injector) loop() {
	runtime.LockOSThread()
	desk := followInputDesktop("")
	last := time.Now()
	for f := range j.ch {
		if time.Since(last) > 300*time.Millisecond {
			desk = followInputDesktop(desk)
			last = time.Now()
		}
		f()
	}
}

func (j *injector) do(f func()) {
	select {
	case j.ch <- f:
	default: // the PC cannot keep up: drop rather than lag behind the operator
	}
}

// must waits for room: a lost "up" would leave a key or a button pressed on the PC.
func (j *injector) must(f func()) {
	select {
	case j.ch <- f:
	case <-time.After(2 * time.Second):
	}
}

// abs converts picture coordinates to SendInput's 0..65535 over the virtual desktop.
func (j *injector) abs(x, y int) (int32, int32) {
	d, sc := j.geom()
	if sc <= 0 {
		sc = 1
	}
	sx := float64(d.X) + float64(x)/sc
	sy := float64(d.Y) + float64(y)/sc
	v := virtualScreen()
	w, h := float64(v.R-v.L-1), float64(v.B-v.T-1)
	if w < 1 || h < 1 {
		return 0, 0
	}
	return int32((sx - float64(v.L)) * 65535 / w), int32((sy - float64(v.T)) * 65535 / h)
}

var buttonFlags = [5][2]uint32{{meLDown, meLUp}, {meMDown, meMUp}, {meRDown, meRUp}, {meXDown, meXUp}, {meXDown, meXUp}}

func (j *injector) mouseMsg(p []byte) {
	if len(p) < 8 {
		return
	}
	kind, btn := p[0], int(p[1])
	x, y := int(binary.LittleEndian.Uint16(p[2:])), int(binary.LittleEndian.Uint16(p[4:]))
	delta := int16(binary.LittleEndian.Uint16(p[6:]))
	put := j.do
	if kind == 2 || kind == 3 {
		put = j.must
	}
	put(func() {
		ax, ay := j.abs(x, y)
		move := mouseInput(ax, ay, 0, meMove|meAbsolute|meVirtDesk)
		switch kind {
		case 1:
			sendInputs(move)
		case 2, 3:
			if btn > 4 {
				return
			}
			fl := buttonFlags[btn][kind-2]
			data := uint32(0)
			if btn == 3 {
				data = 1
			} else if btn == 4 {
				data = 2
			}
			j.mu.Lock()
			j.mouse[uint32(btn)] = kind == 2
			j.mu.Unlock()
			sendInputs(move, mouseInput(ax, ay, data, fl|meAbsolute|meVirtDesk))
		case 4:
			sendInputs(move, mouseInput(ax, ay, uint32(int32(delta)), meWheel|meAbsolute|meVirtDesk))
		case 5:
			sendInputs(move, mouseInput(ax, ay, uint32(int32(delta)), meHWheel|meAbsolute|meVirtDesk))
		}
	})
}

func (j *injector) keyMsg(p []byte) {
	if len(p) < 4 {
		return
	}
	down, scan, ext := p[0] == 1, binary.LittleEndian.Uint16(p[1:]), p[3] == 1
	j.must(func() {
		fl := uint32(keScan)
		if ext {
			fl |= keExtended
		}
		if !down {
			fl |= keUp
		}
		k := uint32(scan)
		if ext {
			k |= 1 << 16
		}
		j.mu.Lock()
		if down {
			j.held[k] = true
		} else {
			delete(j.held, k)
		}
		j.mu.Unlock()
		sendInputs(keyInput(0, scan, fl))
	})
}

// text types characters directly (any language, independent of the PC's layout).
func (j *injector) text(s string) {
	j.do(func() {
		var ins []winInput
		for _, u := range windows.StringToUTF16(s) {
			if u == 0 {
				continue
			}
			if u == '\n' {
				ins = append(ins, keyInput(0x0D, 0, 0), keyInput(0x0D, 0, keUp))
				continue
			}
			ins = append(ins, keyInput(0, u, keUnicode), keyInput(0, u, keUnicode|keUp))
		}
		sendInputs(ins...)
	})
}

// releaseAll lifts every key and button the operator still holds.
func (j *injector) releaseAll() {
	done := make(chan struct{})
	j.must(func() {
		j.mu.Lock()
		var ins []winInput
		for k := range j.held {
			fl := uint32(keScan | keUp)
			if k>>16 != 0 {
				fl |= keExtended
			}
			ins = append(ins, keyInput(0, uint16(k), fl))
		}
		for b, down := range j.mouse {
			if down && b <= 4 {
				data := uint32(0)
				if b >= 3 { // XBUTTON1, XBUTTON2
					data = b - 2
				}
				ins = append(ins, mouseInput(0, 0, data, buttonFlags[b][1]))
			}
		}
		j.held, j.mouse = map[uint32]bool{}, map[uint32]bool{}
		j.mu.Unlock()
		sendInputs(ins...)
		close(done)
	})
	select {
	case <-done:
	case <-time.After(time.Second):
	}
}

// sendSAS is Ctrl+Alt+Del. Windows accepts it from a service (SYSTEM) when the policy SoftwareSASGeneration allows
// services; the module sets that policy (value 1: services only) the first time it is needed.
func sendSAS() error {
	if !isSystem() {
		return errors.New("Ctrl+Alt+Del можно послать только при установленной службе")
	}
	// Windows takes SendSAS only from a service: the agent service that started this module sends it
	stderrMu.Lock()
	_, err := os.Stderr.WriteString("SAS\n")
	stderrMu.Unlock()
	return err
}

func isSystem() bool {
	t := windows.GetCurrentProcessToken()
	u, err := t.GetTokenUser()
	if err != nil {
		return false
	}
	return u.User.Sid.IsWellKnown(windows.WinLocalSystemSid)
}

// ---- clipboard ----

// clipPrivate: password managers mark what they copy with this format; it must not leave the PC.
var clipPrivate = sync.OnceValue(func() uintptr {
	n, _ := windows.UTF16PtrFromString("ExcludeClipboardContentFromMonitorProcessing")
	r, _, _ := user32.NewProc("RegisterClipboardFormatW").Call(uintptr(unsafe.Pointer(n)))
	return r
})

func clipGet() (string, bool) {
	if r, _, _ := procOpenClipboard.Call(0); r == 0 {
		return "", false
	}
	defer procCloseClipboard.Call()
	if r, _, _ := user32.NewProc("IsClipboardFormatAvailable").Call(clipPrivate()); r != 0 {
		return "", false
	}
	h, _, _ := procGetClipData.Call(13) // CF_UNICODETEXT
	if h == 0 {
		return "", true
	}
	p, _, _ := procGlobalLock.Call(h)
	if p == 0 {
		return "", false
	}
	defer procGlobalUnlock.Call(h)
	n, _, _ := procGlobalSize.Call(h)
	u := unsafe.Slice((*uint16)(ptrAt(p)), n/2)
	for i, c := range u {
		if c == 0 {
			u = u[:i]
			break
		}
	}
	return windows.UTF16ToString(u), true
}

func clipSet(s string) error {
	u := windows.StringToUTF16(s)
	var opened bool
	for i := 0; i < 10 && !opened; i++ {
		if r, _, _ := procOpenClipboard.Call(0); r != 0 {
			opened = true
		} else {
			time.Sleep(30 * time.Millisecond)
		}
	}
	if !opened {
		return errors.New("буфер обмена занят")
	}
	defer procCloseClipboard.Call()
	procEmptyClipboard.Call()
	h, _, _ := procGlobalAlloc.Call(0x0002, uintptr(len(u)*2))
	if h == 0 {
		return errors.New("GlobalAlloc failed")
	}
	p, _, _ := procGlobalLock.Call(h)
	copy(unsafe.Slice((*uint16)(ptrAt(p)), len(u)), u)
	procGlobalUnlock.Call(h)
	if r, _, _ := procSetClipData.Call(13, h); r == 0 {
		return errors.New("SetClipboardData failed")
	}
	return nil
}

func clipSeq() uint32 {
	r, _, _ := procGetClipSeq.Call()
	return uint32(r)
}
