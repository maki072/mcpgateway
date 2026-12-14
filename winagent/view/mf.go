//go:build windows

package main

// Video encoders from Media Foundation: the GPU's (NVENC, Quick Sync, AMF: asynchronous MFTs) or Windows' own
// software H.264 encoder. Nothing is bundled: codecs missing on a PC are simply not offered.
// Input is NV12 converted from the captured BGRA (BT.709, limited range); output is H.264 Annex B or AV1 OBUs.

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	mfplat              = windows.NewLazySystemDLL("mfplat.dll")
	procMFStartup       = mfplat.NewProc("MFStartup")
	procMFCreateMT      = mfplat.NewProc("MFCreateMediaType")
	procMFCreateSample  = mfplat.NewProc("MFCreateSample")
	procMFCreateMemBuf  = mfplat.NewProc("MFCreateMemoryBuffer")
	procMFTEnumEx       = mfplat.NewProc("MFTEnumEx")
	mfOnce              sync.Once
	mfErr               error

	catVideoEncoder = mustGUID("{f79eac7d-e545-4387-bdee-d647d7bde42a}")
	mtVideo         = mustGUID("{73646976-0000-0010-8000-00AA00389B71}")
	fmtNV12         = mustGUID("{3231564E-0000-0010-8000-00AA00389B71}")
	fmtH264         = mustGUID("{34363248-0000-0010-8000-00AA00389B71}")
	fmtAV1          = mustGUID("{31305641-0000-0010-8000-00AA00389B71}")

	attrMajorType   = mustGUID("{48eba18e-f8c9-4687-bf11-0a74c9f96a8f}")
	attrSubtype     = mustGUID("{f7e34c9a-42e8-4714-b74b-cb29d72c35e5}")
	attrAvgBitrate  = mustGUID("{20332624-fb0d-4d9e-bd0d-cbf6786c102e}")
	attrFrameSize   = mustGUID("{1652c33d-d6b2-4012-b834-72030849a37d}")
	attrFrameRate   = mustGUID("{c459a2e8-3d2c-4e44-b132-fee5156c7bb0}")
	attrPAR         = mustGUID("{c6376a1e-8d0a-4027-be45-6d9a0ad39bb6}")
	attrInterlace   = mustGUID("{e2724bb8-e676-4806-b4b2-a8d6efb44ccd}")
	attrProfile     = mustGUID("{ad76a80b-2d5c-4e0b-b375-64e520137036}")
	attrYUVMatrix   = mustGUID("{3e23d450-2c75-4d25-a00e-b91670d12327}")
	attrNomRange    = mustGUID("{c21b8ee5-b956-4071-8daf-325edf5cab11}")
	attrAsync       = mustGUID("{f81a699a-649a-497d-8c73-29f8fed6ad7a}")
	attrAsyncUnlock = mustGUID("{e5666d6b-3422-4eb6-a421-da7db1f8e207}")
	attrLowLatency  = mustGUID("{9c27891a-ed7a-40e1-88e8-b22727a024ee}")
	attrCleanPoint  = mustGUID("{9cdf01d8-a0f0-43ba-b077-eaa06cbd728a}")

	iidTransform  = mustGUID("{bf94c121-5b05-4e6f-8000-ba598961414d}")
	iidEventGen   = mustGUID("{2cd0bd52-bcd5-4b89-b62c-eadc0c031e7d}")
	iidCodecAPI   = mustGUID("{901db4c7-31ce-41a2-85dc-8fa0bf41b8da}")
	apiLowLatency = mustGUID("{9c27891a-ed7a-40e1-88e8-b22727a024ee}")
	apiRateMode   = mustGUID("{1c0608e9-370c-4710-8a58-cb6181c42423}")
	apiMeanRate   = mustGUID("{f7222374-2144-4815-b550-a37f8e12ee52}")
	apiGOP        = mustGUID("{95f31b26-95a4-41aa-9303-246a7fc6eef1}")
	apiForceKey   = mustGUID("{398c1b98-8353-475a-9ef2-8f265d260345}")
	apiBFrames    = mustGUID("{8d390aac-dc5c-4200-b57f-814d04babab2}")
)

const (
	mfVersion          = 0x00020070
	mftEnumSync        = 0x01
	mftEnumHardware    = 0x04
	mftEnumSort        = 0x40
	mftMsgBegin        = 0x10000000
	mftMsgStart        = 0x10000003
	mftMsgEnd          = 0x10000002
	mftMsgFlush        = 0x00000000
	mfENeedMoreInput   = 0xC00D6D72
	mfEStreamChange    = 0xC00D6D61
	mfENotAccepting    = 0xC00D36B5
	mfENoEvents        = 0xC00D3E80
	meNeedInput        = 601
	meHaveOutput       = 602
	outProvidesSamples = 0x100
	outCanProvide      = 0x200
)

func mfStartup() error {
	mfOnce.Do(func() {
		if err := procMFStartup.Find(); err != nil {
			mfErr = errors.New("Media Foundation is not available (Windows N without the Media Feature Pack?)")
			return
		}
		if r, _, _ := procMFStartup.Call(mfVersion, 0); failed(r) {
			mfErr = hrErr("MFStartup", r)
		}
	})
	return mfErr
}

// variant is a VARIANT as ICodecAPI takes it (24 bytes on 64-bit Windows).
type variant struct {
	VT       uint16
	_, _, _  uint16
	Val      uint64
	_        uint64
}

type mfEnc struct {
	mft, events, api uintptr
	async            bool
	provides         bool
	outSize          uint32
	w, h, fps        int
	bitrate          int
	codec            string // h264 | av1
	hw               bool
	name             string
	n                int64
	nv12             []byte
	credits          int // NeedInput events received but not used yet (async)
}

func setU32(attrs uintptr, k *windows.GUID, v uint32) uintptr {
	return comCall(attrs, 21, uintptr(unsafe.Pointer(k)), uintptr(v))
}
func setU64(attrs uintptr, k *windows.GUID, v uint64) uintptr {
	return comCall(attrs, 22, uintptr(unsafe.Pointer(k)), uintptr(v))
}
func setGUID(attrs uintptr, k, v *windows.GUID) uintptr {
	return comCall(attrs, 24, uintptr(unsafe.Pointer(k)), uintptr(unsafe.Pointer(v)))
}
func getU32(attrs uintptr, k *windows.GUID) (uint32, bool) {
	var v uint32
	r := comCall(attrs, 7, uintptr(unsafe.Pointer(k)), uintptr(unsafe.Pointer(&v)))
	return v, !failed(r)
}

func (e *mfEnc) mediaType(sub *windows.GUID, out bool) (uintptr, error) {
	var mt uintptr
	if r, _, _ := procMFCreateMT.Call(uintptr(unsafe.Pointer(&mt))); failed(r) {
		return 0, hrErr("MFCreateMediaType", r)
	}
	setGUID(mt, &attrMajorType, &mtVideo)
	setGUID(mt, &attrSubtype, sub)
	setU64(mt, &attrFrameSize, uint64(e.w)<<32|uint64(e.h))
	setU64(mt, &attrFrameRate, uint64(e.fps)<<32|1)
	setU64(mt, &attrPAR, 1<<32|1)
	setU32(mt, &attrInterlace, 2) // progressive
	setU32(mt, &attrYUVMatrix, 1) // BT.709
	setU32(mt, &attrNomRange, 2)  // 16-235
	if out {
		setU32(mt, &attrAvgBitrate, uint32(e.bitrate))
		if e.codec == "h264" {
			setU32(mt, &attrProfile, 77) // Main: CABAC, no B-frames in low-latency mode
		}
	}
	return mt, nil
}

func (e *mfEnc) setAPI(k *windows.GUID, vt uint16, v uint64) {
	if e.api == 0 {
		return
	}
	vr := variant{VT: vt, Val: v}
	comCall(e.api, 9, uintptr(unsafe.Pointer(k)), uintptr(unsafe.Pointer(&vr)))
}

// listMF returns the names of the encoders for codec (h264|av1) on this PC.
func listMF(codec string, hw bool) []string {
	if mfStartup() != nil {
		return nil
	}
	acts, n := enumMF(codec, hw)
	var names []string
	for i := 0; i < n; i++ {
		a := *(*uintptr)(ptrAt(acts + uintptr(i)*8))
		names = append(names, friendlyName(a))
		release(a)
	}
	if acts != 0 {
		procCoTaskFree.Call(acts)
	}
	return names
}

var attrFriendly = mustGUID("{314ffbae-5b41-4c95-9c19-4e7d586face3}") // MFT_FRIENDLY_NAME_Attribute

func friendlyName(act uintptr) string {
	var p uintptr
	var n uint32
	if r := comCall(act, 13, uintptr(unsafe.Pointer(&attrFriendly)), uintptr(unsafe.Pointer(&p)), uintptr(unsafe.Pointer(&n))); failed(r) || p == 0 { // GetAllocatedString
		return "?"
	}
	defer procCoTaskFree.Call(p)
	return windows.UTF16PtrToString((*uint16)(ptrAt(p)))
}

func enumMF(codec string, hw bool) (uintptr, int) {
	sub := fmtH264
	if codec == "av1" {
		sub = fmtAV1
	}
	in := [2]windows.GUID{mtVideo, fmtNV12}
	out := [2]windows.GUID{mtVideo, sub}
	flags := uintptr(mftEnumSync | mftEnumSort)
	if hw {
		flags = mftEnumHardware | mftEnumSort
	}
	var acts uintptr
	var n uint32
	if r, _, _ := procMFTEnumEx.Call(uintptr(unsafe.Pointer(&catVideoEncoder)), flags, uintptr(unsafe.Pointer(&in)), uintptr(unsafe.Pointer(&out)),
		uintptr(unsafe.Pointer(&acts)), uintptr(unsafe.Pointer(&n))); failed(r) {
		return 0, 0
	}
	return acts, int(n)
}

// newMF opens the first encoder that accepts the format. It must be used from one locked, COM-initialised thread.
func newMF(codec string, hw bool, w, h, fps, bitrate int) (*mfEnc, error) {
	if err := mfStartup(); err != nil {
		return nil, err
	}
	acts, n := enumMF(codec, hw)
	if n == 0 {
		kind := "программного"
		if hw {
			kind = "аппаратного"
		}
		return nil, fmt.Errorf("нет %s кодировщика %s", kind, codec)
	}
	defer procCoTaskFree.Call(acts)
	var lastErr error
	var enc *mfEnc
	for i := 0; i < n; i++ {
		a := *(*uintptr)(ptrAt(acts + uintptr(i)*8))
		if enc == nil {
			e := &mfEnc{codec: codec, hw: hw, w: w &^ 1, h: h &^ 1, fps: fps, bitrate: bitrate, name: friendlyName(a)}
			if err := e.open(a); err != nil {
				lastErr = fmt.Errorf("%s: %w", e.name, err)
				e.close()
			} else {
				enc = e
			}
		}
		release(a)
	}
	if enc == nil {
		return nil, lastErr
	}
	return enc, nil
}

func (e *mfEnc) open(act uintptr) error {
	if r := comCall(act, 33, uintptr(unsafe.Pointer(&iidTransform)), uintptr(unsafe.Pointer(&e.mft))); failed(r) { // ActivateObject
		return hrErr("ActivateObject", r)
	}
	var attrs uintptr
	if r := comCall(e.mft, 8, uintptr(unsafe.Pointer(&attrs))); !failed(r) && attrs != 0 { // GetAttributes
		if v, ok := getU32(attrs, &attrAsync); ok && v != 0 {
			setU32(attrs, &attrAsyncUnlock, 1)
			e.async = true
		}
		setU32(attrs, &attrLowLatency, 1)
		release(attrs)
	}
	if api, err := queryInterface(e.mft, &iidCodecAPI); err == nil {
		e.api = api
		e.setAPI(&apiLowLatency, 11, 0xFFFF) // VT_BOOL true
		e.setAPI(&apiRateMode, 19, 0)        // CBR
		e.setAPI(&apiMeanRate, 19, uint64(e.bitrate))
		e.setAPI(&apiGOP, 19, uint64(e.fps*120))
		e.setAPI(&apiBFrames, 19, 0)
	}
	sub := fmtH264
	if e.codec == "av1" {
		sub = fmtAV1
	}
	mt, err := e.mediaType(&sub, true)
	if err != nil {
		return err
	}
	r := comCall(e.mft, 16, 0, mt, 0) // SetOutputType
	release(mt)
	if failed(r) {
		return hrErr("SetOutputType", r)
	}
	mt, err = e.mediaType(&fmtNV12, false)
	if err != nil {
		return err
	}
	r = comCall(e.mft, 15, 0, mt, 0) // SetInputType
	release(mt)
	if failed(r) {
		return hrErr("SetInputType", r)
	}
	var info struct{ Flags, Size, Align uint32 }
	comCall(e.mft, 7, 0, uintptr(unsafe.Pointer(&info))) // GetOutputStreamInfo
	e.provides = info.Flags&(outProvidesSamples|outCanProvide) != 0
	e.outSize = max(info.Size, uint32(e.w*e.h*3/2))
	if e.async {
		g, err := queryInterface(e.mft, &iidEventGen)
		if err != nil {
			return err
		}
		e.events = g
	}
	comCall(e.mft, 23, mftMsgBegin, 0)
	comCall(e.mft, 23, mftMsgStart, 0)
	e.nv12 = make([]byte, e.w*e.h*3/2)
	return nil
}

func (e *mfEnc) close() {
	if e.mft != 0 {
		comCall(e.mft, 23, mftMsgEnd, 0)
		comCall(e.mft, 23, mftMsgFlush, 0)
	}
	release(e.events)
	release(e.api)
	release(e.mft)
	e.events, e.api, e.mft = 0, 0, 0
}

// setBitrate changes the target on the fly.
func (e *mfEnc) setBitrate(b int) {
	e.bitrate = b
	e.setAPI(&apiMeanRate, 19, uint64(b))
}

func (e *mfEnc) sample() (uintptr, error) {
	var s, b uintptr
	if r, _, _ := procMFCreateSample.Call(uintptr(unsafe.Pointer(&s))); failed(r) {
		return 0, hrErr("MFCreateSample", r)
	}
	if r, _, _ := procMFCreateMemBuf.Call(uintptr(len(e.nv12)), uintptr(unsafe.Pointer(&b))); failed(r) {
		release(s)
		return 0, hrErr("MFCreateMemoryBuffer", r)
	}
	var p uintptr
	comCall(b, 3, uintptr(unsafe.Pointer(&p)), 0, 0) // Lock
	copy(unsafe.Slice((*byte)(ptrAt(p)), len(e.nv12)), e.nv12)
	comCall(b, 4)                         // Unlock
	comCall(b, 6, uintptr(len(e.nv12)))   // SetCurrentLength
	comCall(s, 42, b)                     // AddBuffer
	release(b)
	dur := int64(10_000_000 / e.fps)
	comCall(s, 36, uintptr(e.n*dur)) // SetSampleTime
	comCall(s, 38, uintptr(dur))     // SetSampleDuration
	e.n++
	return s, nil
}

// pull takes one output sample; ok=false when the encoder needs more input.
func (e *mfEnc) pull() ([]byte, bool, bool, error) {
	type outBuf struct {
		ID     uint32
		_      uint32
		Sample uintptr
		Status uint32
		_      uint32
		Events uintptr
	}
	for attempt := 0; attempt < 2; attempt++ {
		db := outBuf{}
		if !e.provides {
			var s, b uintptr
			procMFCreateSample.Call(uintptr(unsafe.Pointer(&s)))
			procMFCreateMemBuf.Call(uintptr(e.outSize), uintptr(unsafe.Pointer(&b)))
			comCall(s, 42, b)
			release(b)
			db.Sample = s
		}
		var status uint32
		r := comCall(e.mft, 25, 0, 1, uintptr(unsafe.Pointer(&db)), uintptr(unsafe.Pointer(&status))) // ProcessOutput
		release(db.Events)
		if uint32(r) == mfENeedMoreInput {
			release(db.Sample)
			return nil, false, false, nil
		}
		if uint32(r) == mfEStreamChange { // the encoder wants its output type confirmed again
			release(db.Sample)
			var mt uintptr
			if r := comCall(e.mft, 14, 0, 0, uintptr(unsafe.Pointer(&mt))); !failed(r) { // GetOutputAvailableType
				comCall(e.mft, 16, 0, mt, 0)
				release(mt)
			}
			continue
		}
		if failed(r) {
			release(db.Sample)
			return nil, false, false, hrErr("ProcessOutput", r)
		}
		if db.Sample == 0 { // some encoders (NVIDIA) answer S_OK with no sample: nothing ready yet
			return nil, false, false, nil
		}
		defer release(db.Sample)
		var buf uintptr
		if r := comCall(db.Sample, 41, uintptr(unsafe.Pointer(&buf))); failed(r) { // ConvertToContiguousBuffer
			return nil, false, false, hrErr("ConvertToContiguousBuffer", r)
		}
		defer release(buf)
		var p uintptr
		var n uint32
		comCall(buf, 3, uintptr(unsafe.Pointer(&p)), 0, uintptr(unsafe.Pointer(&n)))
		out := append([]byte(nil), unsafe.Slice((*byte)(ptrAt(p)), n)...)
		comCall(buf, 4)
		key, _ := getU32(db.Sample, &attrCleanPoint)
		return out, key != 0, true, nil
	}
	return nil, false, false, errors.New("encoder keeps changing its output format")
}

// picture is one coded frame. The viewer's decoder takes exactly one per chunk: they are never joined.
type picture struct {
	data []byte
	key  bool
}

// encode feeds one frame (already converted to e.nv12) and returns what the encoder has ready: nothing yet,
// one picture, or several when an asynchronous encoder catches up.
func (e *mfEnc) encode(forceKey bool) ([]picture, error) {
	if forceKey {
		e.setAPI(&apiForceKey, 19, 1)
	}
	var out []picture
	if !e.async {
		s, err := e.sample()
		if err != nil {
			return nil, err
		}
		r := comCall(e.mft, 24, 0, s, 0) // ProcessInput
		release(s)
		if failed(r) && uint32(r) != mfENotAccepting {
			return nil, hrErr("ProcessInput", r)
		}
		for {
			b, k, ok, err := e.pull()
			if err != nil {
				return nil, err
			}
			if !ok {
				break
			}
			out = append(out, picture{b, k})
		}
		return out, nil
	}
	// asynchronous (hardware): input only after METransformNeedInput, output after METransformHaveOutput
	fed := false
	feed := func() error {
		s, err := e.sample()
		if err != nil {
			return err
		}
		r := comCall(e.mft, 24, 0, s, 0)
		release(s)
		if failed(r) {
			return hrErr("ProcessInput", r)
		}
		fed = true
		return nil
	}
	if e.credits > 0 {
		e.credits--
		if err := feed(); err != nil {
			return nil, err
		}
	}
	deadline := time.Now().Add(250 * time.Millisecond)
	for time.Now().Before(deadline) {
		var ev uintptr
		r := comCall(e.events, 3, 1, uintptr(unsafe.Pointer(&ev))) // GetEvent(MF_EVENT_FLAG_NO_WAIT)
		if uint32(r) == mfENoEvents {
			if fed && len(out) > 0 {
				break
			}
			time.Sleep(time.Millisecond)
			continue
		}
		if failed(r) {
			return nil, hrErr("GetEvent", r)
		}
		var typ uint32
		comCall(ev, 33, uintptr(unsafe.Pointer(&typ))) // GetType
		release(ev)
		switch typ {
		case meNeedInput:
			if !fed {
				if err := feed(); err != nil {
					return nil, err
				}
			} else {
				e.credits++
				return out, nil // the encoder buffers: its output comes with a later frame
			}
		case meHaveOutput:
			b, k, ok, err := e.pull()
			if err != nil {
				return nil, err
			}
			if ok {
				out = append(out, picture{b, k})
			}
		}
	}
	if !fed {
		return nil, errors.New("кодировщик не принимает кадры")
	}
	return out, nil
}

// toNV12 converts BGRA to NV12 (BT.709, limited range) into e.nv12, in parallel bands.
func (e *mfEnc) toNV12(f *frame) {
	w, h := e.w, e.h
	yp, uv := e.nv12[:w*h], e.nv12[w*h:]
	stride := f.w * 4
	bands := min(runtime.NumCPU(), 8)
	rows := (h/2 + bands - 1) / bands * 2
	var wg sync.WaitGroup
	for y0 := 0; y0 < h; y0 += rows {
		y1 := min(y0+rows, h)
		wg.Add(1)
		go func(y0, y1 int) {
			defer wg.Done()
			for y := y0; y < y1; y += 2 {
				r0 := f.pix[y*stride:]
				r1 := f.pix[(y+1)*stride:]
				o0, o1 := yp[y*w:], yp[(y+1)*w:]
				ouv := uv[(y/2)*w:]
				for x := 0; x < w; x += 2 {
					i := x * 4
					b00, g00, r00 := int(r0[i]), int(r0[i+1]), int(r0[i+2])
					b01, g01, r01 := int(r0[i+4]), int(r0[i+5]), int(r0[i+6])
					b10, g10, r10 := int(r1[i]), int(r1[i+1]), int(r1[i+2])
					b11, g11, r11 := int(r1[i+4]), int(r1[i+5]), int(r1[i+6])
					o0[x] = byte((47*r00+157*g00+16*b00+128)>>8 + 16)
					o0[x+1] = byte((47*r01+157*g01+16*b01+128)>>8 + 16)
					o1[x] = byte((47*r10+157*g10+16*b10+128)>>8 + 16)
					o1[x+1] = byte((47*r11+157*g11+16*b11+128)>>8 + 16)
					r, g, b := (r00+r01+r10+r11)>>2, (g00+g01+g10+g11)>>2, (b00+b01+b10+b11)>>2
					ouv[x] = byte((-26*r-87*g+112*b+128)>>8 + 128)
					ouv[x+1] = byte((112*r-102*g-10*b+128)>>8 + 128)
				}
			}
		}(y0, y1)
	}
	wg.Wait()
}
