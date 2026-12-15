//go:build windows

package main

// Screen capture: DXGI Desktop Duplication (the GPU tells which frames changed, cheap) with GDI BitBlt as the
// fallback (secure desktop without duplication, remote sessions, odd drivers). Pixels are BGRA, top-down.

import (
	"errors"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type frame struct {
	pix  []byte // BGRA
	w, h int    // stride = w*4
}

type display struct {
	I       int    `json:"i"`
	X       int    `json:"x"`
	Y       int    `json:"y"`
	W       int    `json:"w"`
	H       int    `json:"h"`
	Primary bool   `json:"primary"`
	Name    string `json:"name"`
}

var (
	procEnumDisplayMonitors = user32.NewProc("EnumDisplayMonitors")
	procGetMonitorInfoW     = user32.NewProc("GetMonitorInfoW")
	procGetDC               = user32.NewProc("GetDC")
	procReleaseDC           = user32.NewProc("ReleaseDC")
	procCreateCompatibleDC  = gdi32.NewProc("CreateCompatibleDC")
	procCreateDIBSection    = gdi32.NewProc("CreateDIBSection")
	procSelectObject        = gdi32.NewProc("SelectObject")
	procBitBlt              = gdi32.NewProc("BitBlt")
	procDeleteObject        = gdi32.NewProc("DeleteObject")
	procDeleteDC            = gdi32.NewProc("DeleteDC")
	procGetSystemMetrics    = user32.NewProc("GetSystemMetrics")
)

type rect struct{ L, T, R, B int32 }

// Go never frees a callback and allows about 2000 of them, so there is one for the life of the process.
var (
	monMu   sync.Mutex
	monList []display
	monCB   = syscall.NewCallback(func(h, hdc, lprc, lparam uintptr) uintptr {
		var mi struct {
			Size   uint32
			Mon    rect
			Work   rect
			Flags  uint32
			Device [32]uint16
		}
		mi.Size = uint32(unsafe.Sizeof(mi))
		if r, _, _ := procGetMonitorInfoW.Call(h, uintptr(unsafe.Pointer(&mi))); r != 0 {
			monList = append(monList, display{X: int(mi.Mon.L), Y: int(mi.Mon.T), W: int(mi.Mon.R - mi.Mon.L), H: int(mi.Mon.B - mi.Mon.T),
				Primary: mi.Flags&1 != 0, Name: windows.UTF16ToString(mi.Device[:])})
		}
		return 1
	})
)

// displays lists the monitors, the primary one first.
func displays() []display {
	monMu.Lock()
	defer monMu.Unlock()
	monList = nil
	procEnumDisplayMonitors.Call(0, 0, monCB, 0)
	list := monList
	for i := range list {
		if list[i].Primary && i > 0 {
			list[0], list[i] = list[i], list[0]
		}
	}
	for i := range list {
		list[i].I = i
	}
	return list
}

func virtualScreen() rect {
	x, _, _ := procGetSystemMetrics.Call(76)
	y, _, _ := procGetSystemMetrics.Call(77)
	w, _, _ := procGetSystemMetrics.Call(78)
	h, _, _ := procGetSystemMetrics.Call(79)
	return rect{int32(x), int32(y), int32(x) + int32(w), int32(y) + int32(h)}
}

type capturer interface {
	// next waits up to timeoutMs for a new picture; ok=false when nothing changed.
	next(timeoutMs int) (f *frame, ok bool, err error)
	close()
	kind() string
}

var errLost = errors.New("capture lost (desktop switch or mode change)")

// ---- GDI ----

type gdiCap struct {
	d          display
	mem, bmp   uintptr
	old        uintptr
	bits       uintptr
	buf        frame
	first      bool
}

func newGDI(d display) (*gdiCap, error) {
	g := &gdiCap{d: d, first: true}
	scr, _, _ := procGetDC.Call(0)
	if scr == 0 {
		return nil, errors.New("GetDC failed")
	}
	defer procReleaseDC.Call(0, scr)
	g.mem, _, _ = procCreateCompatibleDC.Call(scr)
	if g.mem == 0 {
		return nil, errors.New("CreateCompatibleDC failed")
	}
	bi := struct {
		Size                    uint32
		Width, Height           int32
		Planes, BitCount        uint16
		Compression, SizeImage  uint32
		XPels, YPels            int32
		ClrUsed, ClrImportant   uint32
	}{Width: int32(d.W), Height: -int32(d.H), Planes: 1, BitCount: 32}
	bi.Size = uint32(unsafe.Sizeof(bi))
	g.bmp, _, _ = procCreateDIBSection.Call(g.mem, uintptr(unsafe.Pointer(&bi)), 0, uintptr(unsafe.Pointer(&g.bits)), 0, 0)
	if g.bmp == 0 || g.bits == 0 {
		procDeleteDC.Call(g.mem)
		return nil, errors.New("CreateDIBSection failed")
	}
	g.old, _, _ = procSelectObject.Call(g.mem, g.bmp)
	g.buf = frame{pix: make([]byte, d.W*d.H*4), w: d.W, h: d.H}
	return g, nil
}

func (g *gdiCap) kind() string { return "gdi" }

func (g *gdiCap) next(timeoutMs int) (*frame, bool, error) {
	scr, _, _ := procGetDC.Call(0)
	if scr == 0 {
		return nil, false, errLost
	}
	r, _, _ := procBitBlt.Call(g.mem, 0, 0, uintptr(g.d.W), uintptr(g.d.H), scr, uintptr(int32(g.d.X)), uintptr(int32(g.d.Y)), 0x00CC0020|0x40000000)
	procReleaseDC.Call(0, scr)
	if r == 0 {
		return nil, false, errLost
	}
	src := unsafe.Slice((*byte)(ptrAt(g.bits)), len(g.buf.pix))
	copy(g.buf.pix, src)
	return &g.buf, true, nil // GDI cannot tell what changed: the encoders compare
}

func (g *gdiCap) close() {
	if g.mem != 0 {
		procSelectObject.Call(g.mem, g.old)
		procDeleteObject.Call(g.bmp)
		procDeleteDC.Call(g.mem)
		g.mem = 0
	}
}

// ---- DXGI Desktop Duplication ----

var (
	dxgi                  = windows.NewLazySystemDLL("dxgi.dll")
	d3d11                 = windows.NewLazySystemDLL("d3d11.dll")
	procCreateDXGIFactory = dxgi.NewProc("CreateDXGIFactory1")
	procD3D11CreateDevice = d3d11.NewProc("D3D11CreateDevice")

	iidDXGIFactory1 = mustGUID("{770aae78-f26f-4dba-a829-253c83d1b387}")
	iidDXGIOutput1  = mustGUID("{00cddea8-939b-4b83-a340-a685226666cc}")
	iidTexture2D    = mustGUID("{6f15aaf2-d208-4e89-9ab4-489535d34f9c}")
)

const (
	dxgiErrWaitTimeout = 0x887A0027
	dxgiErrAccessLost  = 0x887A0026
	dxgiErrNotFound    = 0x887A0002
)

type dxgiCap struct {
	d                  display
	dev, ctx, dupl     uintptr
	staging            uintptr
	w, h               int
	buf                frame
}

type tex2DDesc struct {
	Width, Height, MipLevels, ArraySize, Format uint32
	SampleCount, SampleQuality                  uint32
	Usage, BindFlags, CPUAccessFlags, MiscFlags uint32
}

func newDXGI(d display) (*dxgiCap, error) {
	if err := procCreateDXGIFactory.Find(); err != nil {
		return nil, err
	}
	var fac uintptr
	if r, _, _ := procCreateDXGIFactory.Call(uintptr(unsafe.Pointer(&iidDXGIFactory1)), uintptr(unsafe.Pointer(&fac))); failed(r) {
		return nil, hrErr("CreateDXGIFactory1", r)
	}
	defer release(fac)
	for ai := uint32(0); ; ai++ {
		var ad uintptr
		if r := comCall(fac, 12, uintptr(ai), uintptr(unsafe.Pointer(&ad))); failed(r) { // EnumAdapters1
			break
		}
		for oi := uint32(0); ; oi++ {
			var out uintptr
			if r := comCall(ad, 7, uintptr(oi), uintptr(unsafe.Pointer(&out))); failed(r) { // EnumOutputs
				break
			}
			var desc struct {
				Name     [32]uint16
				R        rect
				Attached int32
				Rotation uint32
				Monitor  uintptr
			}
			comCall(out, 7, uintptr(unsafe.Pointer(&desc))) // GetDesc
			if int(desc.R.L) == d.X && int(desc.R.T) == d.Y && int(desc.R.R-desc.R.L) == d.W && int(desc.R.B-desc.R.T) == d.H {
				c, err := dxgiOpen(d, ad, out, desc.Rotation)
				release(out)
				release(ad)
				return c, err
			}
			release(out)
		}
		release(ad)
	}
	return nil, errors.New("no DXGI output for this display")
}

func dxgiOpen(d display, adapter, output uintptr, rotation uint32) (*dxgiCap, error) {
	if rotation > 1 { // rotated screens: GDI gives upright pixels without extra work
		return nil, errors.New("rotated display")
	}
	c := &dxgiCap{d: d}
	var lvl uint32
	if r, _, _ := procD3D11CreateDevice.Call(adapter, 0, 0, 0x20, 0, 0, 7, uintptr(unsafe.Pointer(&c.dev)), uintptr(unsafe.Pointer(&lvl)), uintptr(unsafe.Pointer(&c.ctx))); failed(r) {
		return nil, hrErr("D3D11CreateDevice", r)
	}
	o1, err := queryInterface(output, &iidDXGIOutput1)
	if err != nil {
		c.close()
		return nil, err
	}
	defer release(o1)
	if r := comCall(o1, 22, c.dev, uintptr(unsafe.Pointer(&c.dupl))); failed(r) { // DuplicateOutput
		c.close()
		return nil, hrErr("DuplicateOutput", r)
	}
	var dd struct {
		W, H, RefN, RefD, Format, Scan, Scale uint32
		Rotation                              uint32
		InSys                                 int32
	}
	comCall(c.dupl, 7, uintptr(unsafe.Pointer(&dd)))
	c.w, c.h = int(dd.W), int(dd.H)
	if c.w != d.W || c.h != d.H {
		c.close()
		return nil, errors.New("duplication size differs from the display")
	}
	td := tex2DDesc{Width: dd.W, Height: dd.H, MipLevels: 1, ArraySize: 1, Format: 87, SampleCount: 1, Usage: 3, CPUAccessFlags: 0x20000}
	if r := comCall(c.dev, 5, uintptr(unsafe.Pointer(&td)), 0, uintptr(unsafe.Pointer(&c.staging))); failed(r) { // CreateTexture2D
		c.close()
		return nil, hrErr("CreateTexture2D", r)
	}
	c.buf = frame{pix: make([]byte, c.w*c.h*4), w: c.w, h: c.h}
	return c, nil
}

func (c *dxgiCap) kind() string { return "dxgi" }

func (c *dxgiCap) next(timeoutMs int) (*frame, bool, error) {
	var fi struct {
		LastPresent, LastMouse int64
		Accum                  uint32
		Coalesced, Protected   int32
		PX, PY                 int32
		PVisible               int32
		MetaSize, ShapeSize    uint32
	}
	var res uintptr
	r := comCall(c.dupl, 8, uintptr(timeoutMs), uintptr(unsafe.Pointer(&fi)), uintptr(unsafe.Pointer(&res))) // AcquireNextFrame
	switch {
	case uint32(r) == dxgiErrWaitTimeout:
		return nil, false, nil
	case uint32(r) == dxgiErrAccessLost:
		return nil, false, errLost
	case failed(r):
		return nil, false, hrErr("AcquireNextFrame", r)
	}
	defer comCall(c.dupl, 14) // ReleaseFrame
	defer release(res)
	// No new picture: only the pointer moved (the cursor travels separately). Right after DuplicateOutput such a
	// frame is often all black, so it must not count as the first picture either: the GDI snapshot covers that.
	if fi.LastPresent == 0 {
		return nil, false, nil
	}
	tex, err := queryInterface(res, &iidTexture2D)
	if err != nil {
		return nil, false, err
	}
	comCall(c.ctx, 47, c.staging, tex) // CopyResource
	release(tex)
	var m struct {
		Data       uintptr
		Row, Depth uint32
	}
	if r := comCall(c.ctx, 14, c.staging, 0, 1, 0, uintptr(unsafe.Pointer(&m))); failed(r) { // Map READ
		return nil, false, hrErr("Map", r)
	}
	if m.Data == 0 || int(m.Row) < c.w*4 { // seen once on a freshly opened duplication: reopen instead of crashing
		comCall(c.ctx, 15, c.staging, 0)
		return nil, false, errLost
	}
	row := c.w * 4
	for y := 0; y < c.h; y++ {
		src := unsafe.Slice((*byte)(ptrAt(m.Data+uintptr(y)*uintptr(m.Row))), row)
		copy(c.buf.pix[y*row:(y+1)*row], src)
	}
	comCall(c.ctx, 15, c.staging, 0) // Unmap
	return &c.buf, true, nil
}

func (c *dxgiCap) close() {
	release(c.staging)
	release(c.dupl)
	release(c.ctx)
	release(c.dev)
	c.staging, c.dupl, c.ctx, c.dev = 0, 0, 0, 0
}

// openCapture prefers duplication and falls back to GDI.
func openCapture(d display, allowDXGI bool) (capturer, error) {
	if allowDXGI {
		if c, err := newDXGI(d); err == nil {
			return c, nil
		}
	}
	return newGDI(d)
}
