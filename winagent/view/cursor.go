//go:build windows

package main

// The mouse pointer travels apart from the picture: its position ~30 times a second when it moves, and its
// shape (PNG with alpha) once per new shape. The viewer draws it on top, so it never lags behind the video.

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/png"
	"runtime"
	"time"
	"unsafe"
)

type cursorShape struct {
	png        []byte
	hotX, hotY int
}

var shapeCache = map[uintptr]cursorShape{}

// drawShape renders a cursor on black and on white and derives the alpha from the difference.
func drawShape(hc uintptr) (cursorShape, bool) {
	if s, ok := shapeCache[hc]; ok {
		return s, true
	}
	var ii struct {
		FIcon      int32
		HotX, HotY uint32
		_          uint32
		Mask       uintptr
		Color      uintptr
	}
	if r, _, _ := procGetIconInfo.Call(hc, uintptr(unsafe.Pointer(&ii))); r == 0 {
		return cursorShape{}, false
	}
	var bm struct {
		Type, W, H, WidthBytes int32
		Planes, Bits           uint16
		_                      uint32
		Data                   uintptr
	}
	src := ii.Color
	if src == 0 {
		src = ii.Mask
	}
	procGetObjectW.Call(src, unsafe.Sizeof(bm), uintptr(unsafe.Pointer(&bm)))
	w, h := int(bm.W), int(bm.H)
	if ii.Color == 0 {
		h /= 2 // monochrome: AND mask over XOR mask
	}
	if ii.Mask != 0 {
		procDeleteObject.Call(ii.Mask)
	}
	if ii.Color != 0 {
		procDeleteObject.Call(ii.Color)
	}
	if w <= 0 || h <= 0 || w > 256 || h > 256 {
		return cursorShape{}, false
	}
	render := func(fill byte) []byte {
		scr, _, _ := procGetDC.Call(0)
		defer procReleaseDC.Call(0, scr)
		mem, _, _ := procCreateCompatibleDC.Call(scr)
		defer procDeleteDC.Call(mem)
		bi := struct {
			Size                   uint32
			Width, Height          int32
			Planes, BitCount       uint16
			Compression, SizeImage uint32
			XPels, YPels           int32
			ClrUsed, ClrImportant  uint32
		}{Width: int32(w), Height: -int32(h), Planes: 1, BitCount: 32}
		bi.Size = uint32(unsafe.Sizeof(bi))
		var bits uintptr
		bmp, _, _ := procCreateDIBSection.Call(mem, uintptr(unsafe.Pointer(&bi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
		if bmp == 0 {
			return nil
		}
		defer procDeleteObject.Call(bmp)
		old, _, _ := procSelectObject.Call(mem, bmp)
		px := unsafe.Slice((*byte)(ptrAt(bits)), w*h*4)
		for i := range px {
			px[i] = fill
		}
		procDrawIconEx.Call(mem, 0, 0, hc, uintptr(w), uintptr(h), 0, 0, 3) // DI_NORMAL
		out := append([]byte(nil), px...)
		procSelectObject.Call(mem, old)
		return out
	}
	blk, wht := render(0), render(255)
	if blk == nil || wht == nil {
		return cursorShape{}, false
	}
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for i := 0; i < w*h; i++ {
		o := i * 4
		a := 255 - (int(wht[o+1]) - int(blk[o+1]))
		a = min(max(a, 0), 255)
		img.Pix[o+3] = byte(a)
		if a > 0 {
			img.Pix[o] = byte(min(int(blk[o+2])*255/a, 255))
			img.Pix[o+1] = byte(min(int(blk[o+1])*255/a, 255))
			img.Pix[o+2] = byte(min(int(blk[o])*255/a, 255))
		}
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	s := cursorShape{png: buf.Bytes(), hotX: int(ii.HotX), hotY: int(ii.HotY)}
	if len(shapeCache) > 64 {
		shapeCache = map[uintptr]cursorShape{}
	}
	shapeCache[hc] = s
	return s, true
}

// cursorLoop sends the pointer while the session runs.
func (s *session) cursorLoop() {
	runtime.LockOSThread()
	desk := followInputDesktop("")
	var lastX, lastY int32 = -99999, -99999
	var lastH uintptr
	lastVis := false
	sent := map[uintptr]bool{}
	tick := time.NewTicker(33 * time.Millisecond)
	defer tick.Stop()
	n := 0
	for {
		select {
		case <-s.done:
			return
		case <-tick.C:
		}
		if n++; n%15 == 0 {
			desk = followInputDesktop(desk)
		}
		var ci struct {
			Size   uint32
			Flags  uint32
			Cursor uintptr
			X, Y   int32
		}
		ci.Size = uint32(unsafe.Sizeof(ci))
		if r, _, _ := procGetCursorInfo.Call(uintptr(unsafe.Pointer(&ci))); r == 0 {
			continue
		}
		vis := ci.Flags&1 != 0
		if ci.X == lastX && ci.Y == lastY && ci.Cursor == lastH && vis == lastVis {
			continue
		}
		lastX, lastY, lastH, lastVis = ci.X, ci.Y, ci.Cursor, vis
		d, sc := s.geom()
		x := int(float64(int(ci.X)-d.X) * sc)
		y := int(float64(int(ci.Y)-d.Y) * sc)
		var shape cursorShape
		haveShape := false
		if vis && ci.Cursor != 0 && !sent[ci.Cursor] {
			if shape, haveShape = drawShape(ci.Cursor); haveShape {
				sent[ci.Cursor] = true
			}
		}
		b := make([]byte, 0, 16+len(shape.png))
		b = binary.LittleEndian.AppendUint16(b, uint16(int16(max(min(x, 32767), -32768))))
		b = binary.LittleEndian.AppendUint16(b, uint16(int16(max(min(y, 32767), -32768))))
		if vis {
			b = append(b, 1)
		} else {
			b = append(b, 0)
		}
		b = binary.LittleEndian.AppendUint32(b, uint32(ci.Cursor))
		b = append(b, byte(min(shape.hotX, 255)), byte(min(shape.hotY, 255)))
		if haveShape {
			b = binary.LittleEndian.AppendUint32(b, uint32(len(shape.png)))
			b = append(b, shape.png...)
		} else {
			b = binary.LittleEndian.AppendUint32(b, 0)
		}
		s.out.hi(msg(mCursor, b))
	}
}
