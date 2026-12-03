package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	gdi32                   = windows.NewLazySystemDLL("gdi32.dll")
	procGetDC               = user32.NewProc("GetDC")
	procReleaseDC           = user32.NewProc("ReleaseDC")
	procGetSystemMetrics    = user32.NewProc("GetSystemMetrics")
	procEnumDisplayMonitors = user32.NewProc("EnumDisplayMonitors")
	procGetMonitorInfoW     = user32.NewProc("GetMonitorInfoW")
	procGetCursorInfo       = user32.NewProc("GetCursorInfo")
	procGetIconInfo         = user32.NewProc("GetIconInfo")
	procDrawIconEx          = user32.NewProc("DrawIconEx")
	procSetCursorPos        = user32.NewProc("SetCursorPos")
	procSendInput           = user32.NewProc("SendInput")
	procVkKeyScanW          = user32.NewProc("VkKeyScanW")
	procCreateCompatibleDC  = gdi32.NewProc("CreateCompatibleDC")
	procCreateDIBSection    = gdi32.NewProc("CreateDIBSection")
	procSelectObject        = gdi32.NewProc("SelectObject")
	procBitBlt              = gdi32.NewProc("BitBlt")
	procDeleteObject        = gdi32.NewProc("DeleteObject")
	procDeleteDC            = gdi32.NewProc("DeleteDC")
)

type rect struct{ L, T, R, B int32 }

type monitor struct {
	R       rect
	Primary bool
}

func monitors() []monitor {
	var list []monitor
	cb := syscall.NewCallback(func(h, hdc, lprc, lparam uintptr) uintptr {
		var mi struct {
			Size  uint32
			Mon   rect
			Work  rect
			Flags uint32
		}
		mi.Size = uint32(unsafe.Sizeof(mi))
		if r, _, _ := procGetMonitorInfoW.Call(h, uintptr(unsafe.Pointer(&mi))); r != 0 {
			list = append(list, monitor{R: mi.Mon, Primary: mi.Flags&1 != 0})
		}
		return 1
	})
	procEnumDisplayMonitors.Call(0, 0, cb, 0)
	// primary first, then left to right
	for i := range list {
		for j := i + 1; j < len(list); j++ {
			a, b := list[i], list[j]
			if b.Primary && !a.Primary || a.Primary == b.Primary && b.R.L < a.R.L {
				list[i], list[j] = b, a
			}
		}
	}
	return list
}

func virtualScreen() rect {
	m := func(i uintptr) int32 { r, _, _ := procGetSystemMetrics.Call(i); return int32(r) }
	x, y := m(76), m(77)
	return rect{x, y, x + m(78), y + m(79)}
}

func screensText() string {
	var sb strings.Builder
	v := virtualScreen()
	fmt.Fprintf(&sb, "all: %d,%d %dx%d\n", v.L, v.T, v.R-v.L, v.B-v.T)
	for i, mo := range monitors() {
		p := ""
		if mo.Primary {
			p = " primary"
		}
		fmt.Fprintf(&sb, "%d: %d,%d %dx%d%s\n", i+1, mo.R.L, mo.R.T, mo.R.R-mo.R.L, mo.R.B-mo.R.T, p)
	}
	return sb.String()
}

// ShotMeta travels in front of the JPEG: 4-byte big-endian length, JSON, image.
type ShotMeta struct {
	Left, Top     int
	Width, Height int     // captured area in screen pixels
	Scale         float64 // image pixel * (1/scale) = screen pixel
	ImgW, ImgH    int
	Screens       string
}

// screenshot args: [display(0=all,1..)] [maxwidth] [quality]
func screenshot(args []string) ([]byte, error) {
	num := func(i, def int) int {
		if i < len(args) {
			if n, err := strconv.Atoi(args[i]); err == nil {
				return n
			}
		}
		return def
	}
	disp, maxW, q := num(0, 0), num(1, 1600), num(2, 70) // display: 0 = primary, -1 = all, n = n-th
	if q < 20 || q > 95 {
		q = 70
	}
	if maxW < 200 || maxW > 4000 {
		maxW = 1600
	}
	r := virtualScreen()
	if disp >= 0 {
		ms := monitors()
		if disp > len(ms) {
			return nil, fmt.Errorf("there are %d display(s)", len(ms))
		}
		if disp == 0 {
			disp = 1 // primary is first
		}
		if len(ms) > 0 {
			r = ms[disp-1].R
		}
	}
	w, h := int(r.R-r.L), int(r.B-r.T)
	if w <= 0 || h <= 0 || w > 32768 || h > 32768 {
		return nil, errors.New("no screen (the session may be disconnected)")
	}
	img, err := capture(r.L, r.T, w, h)
	if err != nil {
		return nil, err
	}
	scale := 1.0
	var out image.Image = img
	if w > maxW {
		scale = float64(maxW) / float64(w)
		out = downscale(img, maxW, int(float64(h)*scale+0.5))
	}
	var jb bytes.Buffer
	if err := jpeg.Encode(&jb, out, &jpeg.Options{Quality: q}); err != nil {
		return nil, err
	}
	meta, _ := json.Marshal(ShotMeta{Left: int(r.L), Top: int(r.T), Width: w, Height: h, Scale: scale,
		ImgW: out.Bounds().Dx(), ImgH: out.Bounds().Dy(), Screens: screensText()})
	res := binary.BigEndian.AppendUint32(nil, uint32(len(meta)))
	res = append(res, meta...)
	return append(res, jb.Bytes()...), nil
}

func capture(x, y int32, w, h int) (*image.RGBA, error) {
	screen, _, _ := procGetDC.Call(0)
	if screen == 0 {
		return nil, errors.New("GetDC failed")
	}
	defer procReleaseDC.Call(0, screen)
	mem, _, _ := procCreateCompatibleDC.Call(screen)
	if mem == 0 {
		return nil, errors.New("CreateCompatibleDC failed")
	}
	defer procDeleteDC.Call(mem)
	type bmiHeader struct {
		Size                          uint32
		Width, Height                 int32
		Planes, BitCount              uint16
		Compression, SizeImage        uint32
		XPels, YPels, ClrUsed, ClrImp int32
	}
	bi := bmiHeader{Width: int32(w), Height: -int32(h), Planes: 1, BitCount: 32}
	bi.Size = uint32(unsafe.Sizeof(bi))
	var bits uintptr
	bmp, _, _ := procCreateDIBSection.Call(mem, uintptr(unsafe.Pointer(&bi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if bmp == 0 || bits == 0 {
		return nil, errors.New("CreateDIBSection failed")
	}
	defer procDeleteObject.Call(bmp)
	old, _, _ := procSelectObject.Call(mem, bmp)
	defer procSelectObject.Call(mem, old)
	const srccopy, captureblt = 0x00CC0020, 0x40000000
	if r, _, e := procBitBlt.Call(mem, 0, 0, uintptr(w), uintptr(h), screen, uintptr(x), uintptr(y), srccopy|captureblt); r == 0 {
		return nil, fmt.Errorf("BitBlt: %v (the screen may be locked or on the UAC desktop)", e)
	}
	// mouse pointer
	var ci struct {
		Size, Flags uint32
		Cursor      uintptr
		X, Y        int32
	}
	ci.Size = uint32(unsafe.Sizeof(ci))
	if r, _, _ := procGetCursorInfo.Call(uintptr(unsafe.Pointer(&ci))); r != 0 && ci.Flags&1 != 0 {
		var ii struct {
			Icon        int32
			XHot, YHot  uint32
			Mask, Color uintptr
		}
		if r, _, _ := procGetIconInfo.Call(ci.Cursor, uintptr(unsafe.Pointer(&ii))); r != 0 {
			if ii.Mask != 0 {
				procDeleteObject.Call(ii.Mask)
			}
			if ii.Color != 0 {
				procDeleteObject.Call(ii.Color)
			}
		}
		procDrawIconEx.Call(mem, uintptr(ci.X-x-int32(ii.XHot)), uintptr(ci.Y-y-int32(ii.YHot)), ci.Cursor, 0, 0, 0, 0, 3)
	}
	src := unsafe.Slice((*byte)(winPtr(bits)), w*h*4)
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for i := 0; i < w*h; i++ {
		img.Pix[i*4], img.Pix[i*4+1], img.Pix[i*4+2], img.Pix[i*4+3] = src[i*4+2], src[i*4+1], src[i*4], 255
	}
	return img, nil
}

// downscale averages source pixels (box filter): text stays readable.
func downscale(src *image.RGBA, w, h int) *image.RGBA {
	sw, sh := src.Bounds().Dx(), src.Bounds().Dy()
	dst := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		y0, y1 := y*sh/h, (y+1)*sh/h
		if y1 <= y0 {
			y1 = y0 + 1
		}
		for x := 0; x < w; x++ {
			x0, x1 := x*sw/w, (x+1)*sw/w
			if x1 <= x0 {
				x1 = x0 + 1
			}
			var r, g, b, n int
			for yy := y0; yy < y1; yy++ {
				o := yy*src.Stride + x0*4
				for xx := x0; xx < x1; xx++ {
					r += int(src.Pix[o])
					g += int(src.Pix[o+1])
					b += int(src.Pix[o+2])
					o += 4
					n++
				}
			}
			d := y*dst.Stride + x*4
			dst.Pix[d], dst.Pix[d+1], dst.Pix[d+2], dst.Pix[d+3] = byte(r/n), byte(g/n), byte(b/n), 255
		}
	}
	return dst
}

// ---- input ----

// InputAction is one step of "mcpwin input" (JSON array on stdin). Coordinates are screen pixels.
type InputAction struct {
	A      string `json:"a"` // move click down up scroll type key wait
	X      int    `json:"x"`
	Y      int    `json:"y"`
	X2     int    `json:"x2"` // drag end
	Y2     int    `json:"y2"`
	Button string `json:"button"` // left right middle
	Double bool   `json:"double"`
	Dy     int    `json:"dy"` // scroll notches, + = up
	Text   string `json:"text"`
	Keys   string `json:"keys"` // e.g. "ctrl+shift+esc", "enter", "alt+f4"
	Ms     int    `json:"ms"`
}

type kbInput struct {
	Type  uint32
	_     uint32
	Vk    uint16
	Scan  uint16
	Flag  uint32
	Time  uint32
	_     uint32
	Extra uintptr
	_     [8]byte
}

type msInput struct {
	Type  uint32
	_     uint32
	Dx    int32
	Dy    int32
	Data  uint32
	Flag  uint32
	Time  uint32
	_     uint32
	Extra uintptr
}

func sendKb(vk, scan uint16, flag uint32) error {
	in := kbInput{Type: 1, Vk: vk, Scan: scan, Flag: flag}
	if r, _, e := procSendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in)); r == 0 {
		return fmt.Errorf("SendInput: %v (input to a program with higher rights or to the UAC/lock screen is blocked)", e)
	}
	return nil
}

func sendMouse(flag, data uint32) error {
	in := msInput{Type: 0, Flag: flag, Data: data}
	if r, _, e := procSendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(kbInput{})); r == 0 {
		return fmt.Errorf("SendInput: %v (input to a program with higher rights or to the UAC/lock screen is blocked)", e)
	}
	return nil
}

var vkNames = map[string]uint16{
	"ctrl": 0x11, "control": 0x11, "shift": 0x10, "alt": 0x12, "win": 0x5B, "windows": 0x5B,
	"enter": 0x0D, "return": 0x0D, "esc": 0x1B, "escape": 0x1B, "tab": 0x09, "space": 0x20, "backspace": 0x08,
	"delete": 0x2E, "del": 0x2E, "insert": 0x2D, "home": 0x24, "end": 0x23, "pageup": 0x21, "pagedown": 0x22,
	"left": 0x25, "up": 0x26, "right": 0x27, "down": 0x28, "printscreen": 0x2C, "capslock": 0x14, "menu": 0x5D, "apps": 0x5D,
}

var extendedVK = map[uint16]bool{0x2E: true, 0x2D: true, 0x24: true, 0x23: true, 0x21: true, 0x22: true, 0x25: true, 0x26: true, 0x27: true, 0x28: true, 0x5B: true, 0x5D: true}

func keyVK(name string) (uint16, error) {
	n := strings.ToLower(strings.TrimSpace(name))
	if v, ok := vkNames[n]; ok {
		return v, nil
	}
	if len(n) >= 2 && n[0] == 'f' {
		if k, err := strconv.Atoi(n[1:]); err == nil && k >= 1 && k <= 24 {
			return uint16(0x70 + k - 1), nil
		}
	}
	if len(n) == 1 {
		c := n[0]
		if c >= 'a' && c <= 'z' {
			return uint16(c - 'a' + 'A'), nil
		}
		if c >= '0' && c <= '9' {
			return uint16(c), nil
		}
		r, _, _ := procVkKeyScanW.Call(uintptr(c))
		if int16(r) != -1 {
			return uint16(r & 0xFF), nil
		}
	}
	return 0, fmt.Errorf("unknown key %q", name)
}

func pressCombo(combo string) error {
	parts := strings.Split(combo, "+")
	var vks []uint16
	for _, p := range parts {
		v, err := keyVK(p)
		if err != nil {
			return err
		}
		vks = append(vks, v)
	}
	if len(vks) == 4 && vks[0] == 0x11 && vks[1] == 0x12 && vks[2] == 0x2E || strings.EqualFold(strings.ReplaceAll(combo, " ", ""), "ctrl+alt+del") {
		return errors.New("Ctrl+Alt+Del cannot be sent")
	}
	ext := func(v uint16) uint32 {
		if extendedVK[v] {
			return 1
		}
		return 0
	}
	for _, v := range vks {
		if err := sendKb(v, 0, ext(v)); err != nil {
			return err
		}
	}
	for i := len(vks) - 1; i >= 0; i-- {
		if err := sendKb(vks[i], 0, ext(vks[i])|2); err != nil {
			return err
		}
	}
	return nil
}

func typeText(s string) error {
	for _, u := range utf16.Encode([]rune(strings.ReplaceAll(s, "\r\n", "\n"))) {
		if u == '\n' {
			if err := pressCombo("enter"); err != nil {
				return err
			}
			continue
		}
		if err := sendKb(0, u, 4); err != nil { // KEYEVENTF_UNICODE
			return err
		}
		if err := sendKb(0, u, 4|2); err != nil {
			return err
		}
	}
	return nil
}

func buttonFlags(b string) (down, up uint32, err error) {
	switch strings.ToLower(b) {
	case "", "left":
		return 0x2, 0x4, nil
	case "right":
		return 0x8, 0x10, nil
	case "middle":
		return 0x20, 0x40, nil
	}
	return 0, 0, fmt.Errorf("unknown button %q", b)
}

func moveTo(x, y int) error {
	if r, _, e := procSetCursorPos.Call(uintptr(x), uintptr(y)); r == 0 {
		return fmt.Errorf("SetCursorPos: %v", e)
	}
	return nil
}

func runInput(in []byte) ([]byte, error) {
	var acts []InputAction
	if err := json.Unmarshal(in, &acts); err != nil {
		return nil, fmt.Errorf("input: %v", err)
	}
	if len(acts) == 0 || len(acts) > 100 {
		return nil, errors.New("input: 1-100 actions")
	}
	var log strings.Builder
	for i, a := range acts {
		var err error
		switch a.A {
		case "move":
			err = moveTo(a.X, a.Y)
		case "click", "down", "up":
			var dn, up uint32
			if dn, up, err = buttonFlags(a.Button); err != nil {
				break
			}
			if a.A == "click" || a.X != 0 || a.Y != 0 {
				if err = moveTo(a.X, a.Y); err != nil {
					break
				}
				time.Sleep(30 * time.Millisecond)
			}
			n := 1
			if a.Double {
				n = 2
			}
			for k := 0; k < n && err == nil; k++ {
				if a.A != "up" {
					err = sendMouse(dn, 0)
				}
				if err == nil && a.A != "down" {
					time.Sleep(20 * time.Millisecond)
					err = sendMouse(up, 0)
				}
				time.Sleep(40 * time.Millisecond)
			}
		case "drag":
			var dn, up uint32
			if dn, up, err = buttonFlags(a.Button); err != nil {
				break
			}
			if err = moveTo(a.X, a.Y); err == nil {
				time.Sleep(30 * time.Millisecond)
				if err = sendMouse(dn, 0); err == nil {
					for s := 1; s <= 10 && err == nil; s++ {
						err = moveTo(a.X+(a.X2-a.X)*s/10, a.Y+(a.Y2-a.Y)*s/10)
						time.Sleep(25 * time.Millisecond)
					}
					if e2 := sendMouse(up, 0); err == nil {
						err = e2
					}
				}
			}
		case "scroll":
			if a.X != 0 || a.Y != 0 {
				err = moveTo(a.X, a.Y)
			}
			if err == nil {
				err = sendMouse(0x0800, uint32(int32(a.Dy*120))) // MOUSEEVENTF_WHEEL
			}
		case "type":
			if len(a.Text) > 4000 {
				err = errors.New("text longer than 4000 characters")
			} else {
				err = typeText(a.Text)
			}
		case "key":
			err = pressCombo(a.Keys)
		case "wait":
			ms := a.Ms
			if ms <= 0 || ms > 10000 {
				ms = 500
			}
			time.Sleep(time.Duration(ms) * time.Millisecond)
		default:
			err = fmt.Errorf("unknown action %q", a.A)
		}
		if err != nil {
			return []byte(log.String()), fmt.Errorf("action %d (%s): %v", i+1, a.A, err)
		}
		fmt.Fprintf(&log, "%d %s ok\n", i+1, a.A)
		time.Sleep(15 * time.Millisecond)
	}
	return []byte(log.String()), nil
}
