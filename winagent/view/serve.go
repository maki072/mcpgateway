//go:build windows

package main

// One operator session: the picture (video codec or tiles), the pointer, input, clipboard, files and the
// optional direct path. Codec "auto" takes the best that works here (AV1 on the GPU, H.264 on the GPU,
// Windows' software H.264, tiles); the operator can pick one. The send rate follows the viewer: a new
// picture goes out only when it has shown the earlier ones, and the bitrate drops when it falls behind.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

var stderrMu sync.Mutex

// logf reports to the agent's window: "LOG <kind> <text>".
func logf(kind, format string, a ...any) {
	stderrMu.Lock()
	fmt.Fprintf(os.Stderr, "LOG %s %s\n", kind, fmt.Sprintf(format, a...))
	stderrMu.Unlock()
}

type settings struct {
	Codec    string  `json:"codec"`   // auto | av1 | h264 | h264-sw | tiles
	Quality  int     `json:"quality"` // 1 low, 2 normal, 3 high
	FPS      int     `json:"fps"`
	Display  int     `json:"display"`
	Scale    float64 `json:"scale"`  // 1, 0.75, 0.5
	Refine   bool    `json:"refine"` // sharpen the still picture after video
	Clip     bool    `json:"clip"`   // send the PC's clipboard to the viewer
	ViewOnly bool    `json:"view_only"`
}

// ---- writer: one queue per priority, to the current transport ----

type writer struct {
	hiCh, vidCh, bulkCh chan []byte
	mu                  sync.Mutex
	relay               io.Writer
	direct              net.Conn
	onDirectFail        func(error)
	bytes               atomic.Int64
	fail                chan error
}

func (w *writer) hi(b []byte) {
	select {
	case w.hiCh <- b:
	case <-time.After(5 * time.Second):
	}
}

func (w *writer) loop(done chan struct{}) {
	for {
		var b []byte
		select {
		case b = <-w.hiCh:
		default:
			select {
			case b = <-w.hiCh:
			case b = <-w.vidCh:
			default:
				select {
				case b = <-w.hiCh:
				case b = <-w.vidCh:
				case b = <-w.bulkCh:
				case <-done:
					return
				}
			}
		}
		w.mu.Lock()
		d := w.direct
		w.mu.Unlock()
		if d != nil {
			_ = d.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, err := d.Write(b); err == nil {
				w.bytes.Add(int64(len(b)))
				continue
			} else {
				w.dropDirect(d, err)
			}
		}
		if _, err := w.relay.Write(b); err != nil {
			select {
			case w.fail <- err:
			default:
			}
			return
		}
		w.bytes.Add(int64(len(b)))
	}
}

func (w *writer) dropDirect(d net.Conn, err error) {
	w.mu.Lock()
	cur := w.direct
	if cur == d {
		w.direct = nil
	}
	w.mu.Unlock()
	if cur == d {
		d.Close()
		if w.onDirectFail != nil {
			w.onDirectFail(err)
		}
	}
}

// ---- session ----

type session struct {
	out      *writer
	in       *injector
	fs       *files
	ov       *overlay
	done     chan struct{}
	stop     sync.Once
	mu       sync.Mutex
	set      settings
	gen      atomic.Int64 // bumped when settings change
	keyReq   atomic.Bool
	sent     atomic.Uint32
	acked    atomic.Uint32
	ackAt    atomic.Int64
	disp     display
	scale    float64
	rate     float64 // adaptive multiplier 0.15..1
	blocked  time.Duration
	frames   int
	codecs   []string
	failed   map[string]bool
	lastIn   atomic.Int64 // unix ms; two transports may deliver input at once
	clipLast string
}

func serve() int {
	setDPIAware()
	s := &session{done: make(chan struct{}), rate: 1, failed: map[string]bool{},
		set: settings{Codec: "auto", Quality: 2, FPS: 30, Scale: 1, Refine: true, Clip: true}}
	s.out = &writer{hiCh: make(chan []byte, 512), vidCh: make(chan []byte, 2), bulkCh: make(chan []byte, 8), relay: os.Stdout, fail: make(chan error, 1)}
	s.out.onDirectFail = func(err error) {
		s.out.hi(jsonMsg(mInfo, map[string]any{"direct": "", "status": "прямое соединение прервалось, работаем через сервер"}))
		s.keyReq.Store(true)
		logf("info", "прямое соединение с оператором прервалось, работа идёт через сервер")
	}
	s.in = newInjector(s.geom)
	s.fs = newFiles(s)
	s.ov = newOverlay()
	go s.out.loop(s.done)
	logf("info", "оператор видит экран")
	go s.captureLoop()
	go s.cursorLoop()
	go s.clipLoop()
	go s.statsLoop()
	go func() { s.read(os.Stdin, false); s.end() }()
	select {
	case <-s.done:
	case <-s.out.fail:
		s.end()
	}
	s.in.releaseAll()
	s.fs.closeAll()
	s.ov.close()
	time.Sleep(100 * time.Millisecond)
	return 0
}

func (s *session) end() { s.stop.Do(func() { close(s.done) }) }

func (s *session) geom() (display, float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.disp, s.scale
}

func (s *session) settings() settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.set
}

// read handles the viewer's messages from one transport.
func (s *session) read(r io.Reader, direct bool) {
	hdr := make([]byte, 5)
	for {
		typ, p, err := readMsg(r, hdr)
		if err != nil {
			return
		}
		switch typ {
		case vMouse, vKey, vText:
			if s.settings().ViewOnly {
				continue
			}
			now := time.Now().UnixMilli()
			if now-s.lastIn.Swap(now) > 120_000 {
				logf("write", "оператор управляет мышью и клавиатурой")
			}
			switch typ {
			case vMouse:
				s.in.mouseMsg(p)
			case vKey:
				s.in.keyMsg(p)
			case vText:
				s.in.text(string(p))
			}
		case vAck:
			if len(p) >= 4 {
				s.acked.Store(binary.LittleEndian.Uint32(p))
				s.ackAt.Store(time.Now().UnixMilli())
			}
		case vClipSet:
			if s.settings().ViewOnly {
				continue
			}
			t := string(p)
			s.mu.Lock()
			s.clipLast = t
			s.mu.Unlock()
			if err := clipSet(t); err != nil {
				s.out.hi(jsonMsg(mInfo, map[string]any{"error": "буфер обмена: " + err.Error()}))
			} else {
				logf("write", "оператор вставил текст в буфер обмена (%d символов)", len([]rune(t)))
			}
		case vCtrl:
			s.ctrl(p)
		case vFS:
			if s.settings().ViewOnly {
				var r fsReq
				_ = json.Unmarshal(p, &r)
				if r.Op != "list" && r.Op != "get" && r.Op != "cancel" {
					continue
				}
			}
			s.fs.handle(p)
		case vFSData:
			s.fs.data(p)
		}
	}
}

func (s *session) ctrl(p []byte) {
	var c struct {
		Set    *json.RawMessage `json:"set"`
		Key    bool             `json:"key"`
		SAS    bool             `json:"sas"`
		Direct *directOffer     `json:"direct"`
		Ping   int64            `json:"ping"`
	}
	if json.Unmarshal(p, &c) != nil {
		return
	}
	if c.Ping != 0 {
		s.out.hi(jsonMsg(mInfo, map[string]any{"pong": c.Ping}))
	}
	if c.Key {
		s.keyReq.Store(true)
	}
	if c.Set != nil {
		s.mu.Lock()
		old := s.set
		_ = json.Unmarshal(*c.Set, &s.set)
		n := &s.set
		n.Quality = min(max(n.Quality, 1), 3)
		n.FPS = min(max(n.FPS, 5), 60)
		if n.Scale != 1 && n.Scale != 0.75 && n.Scale != 0.5 {
			n.Scale = 1
		}
		changed := old.Codec != n.Codec || old.Display != n.Display || old.Scale != n.Scale || old.FPS != n.FPS
		if old.Quality != n.Quality {
			s.rate = 1
		}
		if old.Codec != n.Codec {
			s.failed = map[string]bool{}
		}
		s.mu.Unlock()
		if changed {
			s.gen.Add(1)
		}
		if old.ViewOnly != n.ViewOnly && n.ViewOnly {
			s.in.releaseAll()
		}
	}
	if c.SAS && !s.settings().ViewOnly {
		if err := sendSAS(); err != nil {
			s.out.hi(jsonMsg(mInfo, map[string]any{"error": err.Error()}))
		} else {
			logf("write", "оператор нажал Ctrl+Alt+Del")
		}
	}
	if c.Direct != nil {
		go s.tryDirect(*c.Direct)
	}
}

func (s *session) tryDirect(o directOffer) {
	c, addr, err := dialDirect(context.Background(), o)
	if err != nil {
		s.out.hi(jsonMsg(mInfo, map[string]any{"direct": "", "direct_error": err.Error()}))
		return
	}
	s.out.mu.Lock()
	old := s.out.direct
	s.out.direct = c
	s.out.mu.Unlock()
	if old != nil {
		old.Close()
	}
	s.keyReq.Store(true)
	logf("info", "прямое соединение с оператором") // the address stays out of the log: it is on the PC, and in the quiet build it is operator infrastructure
	s.out.hi(jsonMsg(mInfo, map[string]any{"direct": addr, "status": "прямое соединение"}))
	go func() {
		s.read(c, true)
		s.out.dropDirect(c, io.EOF)
	}()
}

// ---- picture ----

type venc interface {
	encode(f *frame, key bool) ([]picture, error)
	name() string
	codec() byte
	setBitrate(int)
	close()
}

type mfVideo struct{ e *mfEnc }

func (m *mfVideo) encode(f *frame, key bool) (out []picture, err error) {
	defer func() { // a driver fault must not end the session: the caller falls back to the next codec
		if p := recover(); p != nil {
			out, err = nil, fmt.Errorf("encoder crashed: %v", p)
		}
	}()
	m.e.toNV12(f)
	return m.e.encode(key)
}
func (m *mfVideo) name() string { return m.e.name }
func (m *mfVideo) codec() byte {
	if m.e.codec == "av1" {
		return codecAV1
	}
	return codecH264
}
func (m *mfVideo) setBitrate(b int) { m.e.setBitrate(b) }
func (m *mfVideo) close()           { m.e.close() }

func (s *session) bitrate(w, h, fps, q int) int {
	bpp := [4]float64{0, 0.035, 0.07, 0.14}[q]
	s.mu.Lock()
	r := s.rate
	s.mu.Unlock()
	return max(int(float64(w*h*fps)*bpp*r), 250_000)
}

// pickEncoder: a video encoder, or nil for the tile codec.
func (s *session) pickEncoder(st settings, w, h int) (venc, string) {
	order := map[string][]string{
		"auto":    {"av1", "h264", "h264-sw", "tiles"},
		"av1":     {"av1", "h264", "h264-sw", "tiles"},
		"h264":    {"h264", "h264-sw", "tiles"},
		"h264-sw": {"h264-sw", "tiles"},
		"tiles":   {"tiles"},
	}[st.Codec]
	if order == nil {
		order = []string{"tiles"}
	}
	for _, c := range order {
		s.mu.Lock()
		bad := s.failed[c]
		s.mu.Unlock()
		if bad {
			continue
		}
		if c == "tiles" {
			return nil, "tiles"
		}
		codec, hw := "h264", c != "h264-sw"
		if c == "av1" {
			codec = "av1"
		}
		e, err := newMF(codec, hw, w, h, st.FPS, s.bitrate(w, h, st.FPS, st.Quality))
		if err != nil {
			s.mu.Lock()
			s.failed[c] = true
			s.mu.Unlock()
			if st.Codec == c {
				s.out.hi(jsonMsg(mInfo, map[string]any{"status": "кодек " + c + " недоступен: " + err.Error()}))
			}
			continue
		}
		return &mfVideo{e}, c
	}
	return nil, "tiles"
}

// differ finds the tiles that changed since the last frame (for the sharpening layer and to skip still frames).
type differ struct{ prev []byte }

func (d *differ) mask(f *frame) ([]byte, bool) {
	cols, rows := (f.w+tile-1)/tile, (f.h+tile-1)/tile
	mask := make([]byte, (cols*rows+7)/8)
	if len(d.prev) != len(f.pix) {
		d.prev = append([]byte(nil), f.pix...)
		for i := range mask {
			mask[i] = 0xFF
		}
		return mask, true
	}
	stride := f.w * 4
	any := false
	for ty := 0; ty < rows; ty++ {
		for tx := 0; tx < cols; tx++ {
			x0, y0 := tx*tile, ty*tile
			tw, th := min(tile, f.w-x0), min(tile, f.h-y0)
			for y := y0; y < y0+th; y++ {
				o := y*stride + x0*4
				if !bytes.Equal(f.pix[o:o+tw*4], d.prev[o:o+tw*4]) {
					i := ty*cols + tx
					mask[i/8] |= 1 << (i % 8)
					any = true
					for yy := y0; yy < y0+th; yy++ {
						oo := yy*stride + x0*4
						copy(d.prev[oo:oo+tw*4], f.pix[oo:oo+tw*4])
					}
					break
				}
			}
		}
	}
	return mask, any
}

// scaleTo resizes src into dst (bilinear, for 0.5 and 0.75).
func scaleTo(src, dst *frame) {
	sx := float64(src.w) / float64(dst.w)
	sy := float64(src.h) / float64(dst.h)
	var wg sync.WaitGroup
	bands := min(runtime.NumCPU(), 8)
	step := (dst.h + bands - 1) / bands
	for y0 := 0; y0 < dst.h; y0 += step {
		wg.Add(1)
		go func(y0, y1 int) {
			defer wg.Done()
			for y := y0; y < y1; y++ {
				fy := (float64(y)+0.5)*sy - 0.5
				iy := max(int(fy), 0)
				wy := fy - float64(iy)
				iy1 := min(iy+1, src.h-1)
				for x := 0; x < dst.w; x++ {
					fx := (float64(x)+0.5)*sx - 0.5
					ix := max(int(fx), 0)
					wx := fx - float64(ix)
					ix1 := min(ix+1, src.w-1)
					o := (y*dst.w + x) * 4
					for c := 0; c < 3; c++ {
						a := float64(src.pix[(iy*src.w+ix)*4+c])
						b := float64(src.pix[(iy*src.w+ix1)*4+c])
						cc := float64(src.pix[(iy1*src.w+ix)*4+c])
						d := float64(src.pix[(iy1*src.w+ix1)*4+c])
						v := (a*(1-wx)+b*wx)*(1-wy) + (cc*(1-wx)+d*wx)*wy
						dst.pix[o+c] = byte(v + 0.5)
					}
					dst.pix[o+3] = 255
				}
			}
		}(y0, min(y0+step, dst.h))
	}
	wg.Wait()
}

func (s *session) captureLoop() {
	done := comThread()
	defer done()
	desk := followInputDesktop("")
	var codecs []string
	for _, c := range []struct {
		id, codec string
		hw        bool
	}{{"av1", "av1", true}, {"h264", "h264", true}, {"h264-sw", "h264", false}} {
		if len(listMF(c.codec, c.hw)) > 0 {
			codecs = append(codecs, c.id)
		}
	}
	codecs = append(codecs, "tiles")
	s.codecs = codecs
	hello := false
	for {
		select {
		case <-s.done:
			return
		default:
		}
		st := s.settings()
		ds := displays()
		if len(ds) == 0 {
			time.Sleep(time.Second)
			continue
		}
		if st.Display < 0 || st.Display >= len(ds) {
			st.Display = 0
		}
		d := ds[st.Display]
		gen := s.gen.Load()
		cp, err := openCapture(d, true)
		if err != nil {
			s.out.hi(jsonMsg(mInfo, map[string]any{"error": "захват экрана: " + err.Error()}))
			time.Sleep(time.Second)
			desk = followInputDesktop(desk)
			continue
		}
		fw, fh := int(float64(d.W)*st.Scale)&^1, int(float64(d.H)*st.Scale)&^1
		s.mu.Lock()
		s.disp, s.scale = d, float64(fw)/float64(d.W)
		s.mu.Unlock()
		if desk == "Default" || desk == "" {
			s.ov.show(d)
		}
		enc, codecName := s.pickEncoder(st, fw, fh)
		if !hello {
			s.out.hi(jsonMsg(mHello, map[string]any{"ver": version, "displays": ds, "codecs": codecs, "settings": st, "sas": isSystem(), "files": true}))
			hello = true
		}
		encName := "плитки PNG/JPEG"
		if enc != nil {
			encName = enc.name()
		}
		s.out.hi(jsonMsg(mInfo, map[string]any{"codec": codecName, "encoder": encName, "capture": cp.kind(), "w": fw, "h": fh,
			"display": d.I, "displays": ds, "desktop": desk, "scale": s.scale, "settings": st}))
		err = s.run(cp, enc, st, fw, fh, gen, &desk)
		cp.close()
		if enc != nil {
			enc.close()
		}
		if err != nil && enc != nil && err != errLost && err != errReopen {
			s.mu.Lock()
			s.failed[codecName] = true
			s.mu.Unlock()
			s.out.hi(jsonMsg(mInfo, map[string]any{"status": "кодек " + codecName + " сбоит (" + err.Error() + "), переключаемся"}))
		}
		if err == errLost {
			time.Sleep(50 * time.Millisecond)
		}
	}
}

var errReopen = fmt.Errorf("reopen")

// run streams one capture + encoder until something changes.
func (s *session) run(cp capturer, enc venc, st settings, fw, fh int, gen int64, desk *string) error {
	dbg("run start %s %dx%d", cp.kind(), fw, fh)
	interval := time.Second / time.Duration(st.FPS)
	var scaled *frame
	if fw != s.disp.W || fh != s.disp.H {
		scaled = &frame{pix: make([]byte, fw*fh*4), w: fw, h: fh}
	}
	var tiles *tileEnc
	if enc == nil {
		tiles = newTiles(65, false)
	}
	refiner := newTiles(90, true)
	refiner.layer = 1
	dif := &differ{}
	var last *frame
	if g, err := newGDI(s.disp); err == nil { // duplication gives nothing until the screen changes: start from a snapshot
		if f0, ok, _ := g.next(0); ok {
			cp0 := &frame{pix: append([]byte(nil), f0.pix...), w: f0.w, h: f0.h}
			if scaled != nil {
				last = &frame{pix: make([]byte, fw*fh*4), w: fw, h: fh}
				scaleTo(cp0, last)
			} else {
				last = cp0
			}
		}
		g.close()
	}
	flush := 0 // the encoder holds frames back: repeat the last one until it gives them out
	lastChange := time.Now()
	refined := true
	next := time.Now()
	checkDesk := time.Now()
	s.keyReq.Store(true)
	curRate := s.bitrate(fw, fh, st.FPS, st.Quality)
	for {
		select {
		case <-s.done:
			return nil
		default:
		}
		if s.gen.Load() != gen {
			return errReopen
		}
		if time.Since(checkDesk) > 500*time.Millisecond {
			checkDesk = time.Now()
			if nd := followInputDesktop(*desk); nd != *desk {
				*desk = nd
				return errReopen
			}
			if enc != nil {
				if r := s.bitrate(fw, fh, st.FPS, s.settings().Quality); r != curRate {
					curRate = r
					enc.setBitrate(r)
				}
			}
		}
		// flow control: at most two pictures the viewer has not shown yet
		if s.sent.Load()-s.acked.Load() >= 2 && time.Now().UnixMilli()-s.ackAt.Load() < 2000 {
			time.Sleep(5 * time.Millisecond)
			s.mu.Lock()
			s.blocked += 5 * time.Millisecond
			s.mu.Unlock()
			continue
		}
		if d := time.Until(next); d > 0 {
			time.Sleep(d)
		}
		next = time.Now().Add(interval)
		f, ok, err := cp.next(int(interval / time.Millisecond))
		if err != nil {
			return errLost
		}
		force := s.keyReq.Swap(false)
		if ok {
			if scaled != nil {
				scaleTo(f, scaled)
				f = scaled
			}
			last = f
		} else if (force || flush > 0) && last != nil {
			f = last
			if !force {
				flush--
			}
		} else {
			if force {
				s.keyReq.Store(true) // nothing captured yet: try again
			}
			if !refined && last != nil && time.Since(lastChange) > 700*time.Millisecond {
				refined = true
				if enc != nil && s.settings().Refine {
					if b := refiner.encode(last, s.sent.Load()+1, false); b != nil {
						s.sendVideo(b)
					}
				}
			}
			continue
		}
		mask, changed := dif.mask(f)
		if !changed && !force && flush == 0 {
			if !refined && time.Since(lastChange) > 700*time.Millisecond {
				refined = true
				if enc != nil && s.settings().Refine {
					if b := refiner.encode(f, s.sent.Load()+1, false); b != nil {
						s.sendVideo(b)
					}
				}
			}
			continue
		}
		lastChange, refined = time.Now(), false
		if enc == nil {
			tiles.quality = s.jpegQ(st.Quality)
			if b := tiles.encode(f, s.sent.Load()+1, force); b != nil {
				s.sendVideo(b)
			}
			continue
		}
		pics, err := enc.encode(f, force)
		dbg("encode force=%v -> %d pictures err=%v", force, len(pics), err)
		if err != nil {
			return err
		}
		if len(pics) == 0 {
			if ok || force { // a real change is stuck in the encoder (not one of our repeats)
				flush = 6
			}
			continue
		}
		if force {
			mask = nil // a key frame: the viewer drops the whole sharpening layer
		}
		for _, p := range pics {
			s.sendVideo(msg(mVideo, videoBody(enc.codec(), p, fw, fh, s.sent.Load()+1, mask)))
		}
	}
}

// videoBody is the payload of one video message: codec, key flag, size, sequence, changed-tile mask, picture.
func videoBody(codec byte, p picture, w, h int, seq uint32, mask []byte) []byte {
	hdr := make([]byte, 0, 12+len(mask)+len(p.data))
	hdr = append(hdr, codec, 0)
	if p.key {
		hdr[1] = 1
	}
	hdr = binary.LittleEndian.AppendUint16(hdr, uint16(w))
	hdr = binary.LittleEndian.AppendUint16(hdr, uint16(h))
	hdr = binary.LittleEndian.AppendUint32(hdr, seq)
	hdr = binary.LittleEndian.AppendUint16(hdr, uint16(len(mask)))
	hdr = append(hdr, mask...)
	return append(hdr, p.data...)
}

func (s *session) jpegQ(q int) int {
	s.mu.Lock()
	r := s.rate
	s.mu.Unlock()
	return max(int(float64([4]int{0, 45, 65, 85}[q])*(0.4+0.6*r)), 25)
}

// sendVideo queues a picture and counts it for flow control.
func (s *session) sendVideo(b []byte) {
	s.sent.Add(1)
	if s.ackAt.Load() == 0 {
		s.ackAt.Store(time.Now().UnixMilli())
	}
	s.mu.Lock()
	s.frames++
	s.mu.Unlock()
	select {
	case s.out.vidCh <- b:
	case <-s.done:
	}
}

// statsLoop adapts the rate every 2 s and reports it.
func (s *session) statsLoop() {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	var lastBytes int64
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
		}
		s.mu.Lock()
		blocked := s.blocked
		s.blocked = 0
		frames := s.frames
		s.frames = 0
		switch {
		case blocked > 600*time.Millisecond:
			s.rate = max(s.rate*0.7, 0.15)
		case blocked < 100*time.Millisecond && s.rate < 1:
			s.rate = min(s.rate*1.15, 1)
		}
		rate := s.rate
		s.mu.Unlock()
		b := s.out.bytes.Load()
		kbps := (b - lastBytes) * 8 / 2000
		lastBytes = b
		s.out.hi(jsonMsg(mInfo, map[string]any{"stats": map[string]any{"fps": float64(frames) / 2, "kbps": kbps, "rate": rate}}))
	}
}

// clipLoop sends the PC's clipboard text to the viewer when it changes there.
func (s *session) clipLoop() {
	runtime.LockOSThread()
	seq := clipSeq()
	for {
		select {
		case <-s.done:
			return
		case <-time.After(600 * time.Millisecond):
		}
		n := clipSeq()
		if n == seq || !s.settings().Clip {
			seq = n
			continue
		}
		seq = n
		t, ok := clipGet()
		if !ok || t == "" || len(t) > 1<<20 {
			continue
		}
		s.mu.Lock()
		same := t == s.clipLast
		s.clipLast = t
		s.mu.Unlock()
		if !same {
			s.out.hi(msg(mClip, []byte(t)))
		}
	}
}

var debug = os.Getenv("MCPVIEW_DEBUG") != ""

func dbg(format string, a ...any) {
	if debug {
		logf("debug", format, a...)
	}
}
