//go:build windows

package main

// The tile codec: the screen in 64×64 tiles, only changed ones are sent. Runs of changed tiles in a row are
// packed into one picture: lossless PNG with a palette when it has few colours (text, windows, the usual
// desktop), JPEG otherwise (photos, video). Works everywhere and is also the "sharpening" pass after video.

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"runtime"
	"sync"
)

const tile = 64

type tileEnc struct {
	prev    []byte
	w, h    int
	layer   byte // 0: the picture itself (tile codec), 1: sharpening layer over video
	quality int  // JPEG quality
	photoQ  int  // quality for photo tiles in the sharpening pass
	refine  bool // sharpening pass: high JPEG quality
	png     png.Encoder
}

type pngPool struct{ b *png.EncoderBuffer }

func (p *pngPool) Get() *png.EncoderBuffer  { return p.b }
func (p *pngPool) Put(b *png.EncoderBuffer) { p.b = b }

func newTiles(quality int, refine bool) *tileEnc {
	return &tileEnc{quality: quality, refine: refine, photoQ: 80}
}

type tileRect struct {
	x, y, w, h int
	fmt        byte
	data       []byte
}

// encode returns a tiles message, or nil when nothing changed. all=true sends the whole picture.
func (t *tileEnc) encode(f *frame, seq uint32, all bool) []byte {
	if t.w != f.w || t.h != f.h || t.prev == nil {
		t.w, t.h = f.w, f.h
		t.prev = make([]byte, len(f.pix))
		all = true
	}
	stride := f.w * 4
	var rects []*tileRect
	for ty := 0; ty < f.h; ty += tile {
		th := min(tile, f.h-ty)
		run := -1
		flush := func(end int) {
			if run >= 0 {
				rects = append(rects, &tileRect{x: run, y: ty, w: end - run, h: th})
				run = -1
			}
		}
		for tx := 0; tx < f.w; tx += tile {
			tw := min(tile, f.w-tx)
			changed := all
			if !changed {
				for y := ty; y < ty+th; y++ {
					o := y*stride + tx*4
					if !bytes.Equal(f.pix[o:o+tw*4], t.prev[o:o+tw*4]) {
						changed = true
						break
					}
				}
			}
			if changed {
				if run < 0 {
					run = tx
				}
				if tx+tw-run >= 256 {
					flush(tx + tw)
				}
			} else {
				flush(tx)
			}
		}
		flush(f.w)
	}
	if len(rects) == 0 {
		return nil
	}
	var wg sync.WaitGroup
	work := make(chan *tileRect)
	for i := 0; i < min(runtime.NumCPU(), 8); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			enc := png.Encoder{CompressionLevel: png.BestSpeed, BufferPool: &pngPool{}}
			for r := range work {
				t.encodeRect(f, r, &enc)
			}
		}()
	}
	for _, r := range rects {
		work <- r
	}
	close(work)
	wg.Wait()
	for _, r := range rects {
		for y := r.y; y < r.y+r.h; y++ {
			o := y*stride + r.x*4
			copy(t.prev[o:o+r.w*4], f.pix[o:o+r.w*4])
		}
	}
	size := 10
	for _, r := range rects {
		size += 13 + len(r.data)
	}
	b := make([]byte, 11, size+1)
	binary.LittleEndian.PutUint32(b[0:], seq)
	b[4] = t.layer
	binary.LittleEndian.PutUint16(b[5:], uint16(f.w))
	binary.LittleEndian.PutUint16(b[7:], uint16(f.h))
	binary.LittleEndian.PutUint16(b[9:], uint16(len(rects)))
	for _, r := range rects {
		b = binary.LittleEndian.AppendUint16(b, uint16(r.x))
		b = binary.LittleEndian.AppendUint16(b, uint16(r.y))
		b = binary.LittleEndian.AppendUint16(b, uint16(r.w))
		b = binary.LittleEndian.AppendUint16(b, uint16(r.h))
		b = append(b, r.fmt)
		b = binary.LittleEndian.AppendUint32(b, uint32(len(r.data)))
		b = append(b, r.data...)
	}
	return msg(mTiles, b)
}

// encodeRect picks PNG with a palette (≤256 colours) or JPEG for one rectangle.
func (t *tileEnc) encodeRect(f *frame, r *tileRect, enc *png.Encoder) {
	stride := f.w * 4
	pal := map[uint32]uint8{}
	var list color.Palette
	few := true
	var last uint32 = 1 << 31
	for y := r.y; y < r.y+r.h && few; y++ {
		row := f.pix[y*stride+r.x*4 : y*stride+(r.x+r.w)*4]
		for i := 0; i < len(row); i += 4 {
			c := uint32(row[i]) | uint32(row[i+1])<<8 | uint32(row[i+2])<<16
			if c == last {
				continue
			}
			last = c
			if _, ok := pal[c]; !ok {
				if len(pal) == 256 {
					few = false
					break
				}
				pal[c] = uint8(len(pal))
				list = append(list, color.RGBA{R: row[i+2], G: row[i+1], B: row[i], A: 255})
			}
		}
	}
	var buf bytes.Buffer
	if few {
		img := image.NewPaletted(image.Rect(0, 0, r.w, r.h), list)
		for y := 0; y < r.h; y++ {
			row := f.pix[(r.y+y)*stride+r.x*4:]
			o := img.Pix[y*img.Stride:]
			for x := 0; x < r.w; x++ {
				i := x * 4
				o[x] = pal[uint32(row[i])|uint32(row[i+1])<<8|uint32(row[i+2])<<16]
			}
		}
		if enc.Encode(&buf, img) == nil {
			r.fmt, r.data = fmtPNG, buf.Bytes()
			return
		}
		buf.Reset()
	}
	img := image.NewRGBA(image.Rect(0, 0, r.w, r.h))
	for y := 0; y < r.h; y++ {
		row := f.pix[(r.y+y)*stride+r.x*4 : (r.y+y)*stride+(r.x+r.w)*4]
		o := img.Pix[y*img.Stride:]
		for i := 0; i < len(row); i += 4 {
			o[i], o[i+1], o[i+2], o[i+3] = row[i+2], row[i+1], row[i], 255
		}
	}
	q := t.quality
	if t.refine {
		q = t.photoQ
	}
	_ = jpeg.Encode(&buf, img, &jpeg.Options{Quality: q})
	r.fmt, r.data = fmtJPEG, buf.Bytes()
}
