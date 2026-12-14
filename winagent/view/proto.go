//go:build windows

package main

// The view protocol, the same over the gateway relay and over a direct connection. Every message is
// [u32 little-endian length of type+payload][u8 type][payload]. JSON payloads are UTF-8.

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
)

const (
	// module -> viewer
	mHello  = 0x01 // json: displays, codecs, current settings
	mVideo  = 0x02 // [codec u8][flags u8: 1=key][w u16][h u16][seq u32][mask len u16][changed-tile bitmap] + H.264 Annex B / AV1 OBUs
	mTiles  = 0x03 // [seq u32][layer u8: 0 picture, 1 sharpening over video][w u16][h u16][n u16] n × ([x u16][y u16][w u16][h u16][fmt u8: 1=png 2=jpeg][len u32][data])
	mCursor = 0x04 // [x i16][y i16][visible u8][id u32][hotx u8][hoty u8][pnglen u32][png]
	mClip   = 0x05 // clipboard text of the PC
	mInfo   = 0x06 // json: status, error, codec, stats, direct
	mFS     = 0x07 // json: file operation answers
	mFSData = 0x08 // [id u32] + bytes of a download

	// viewer -> module
	vMouse   = 0x10 // [kind u8: 1 move 2 down 3 up 4 wheel 5 hwheel][button u8: 0 left 1 middle 2 right 3 x1 4 x2][x u16][y u16][delta i16]
	vKey     = 0x11 // [down u8][scan u16][extended u8]
	vClipSet = 0x12 // text for the PC's clipboard
	vCtrl    = 0x13 // json: settings and requests
	vAck     = 0x14 // [seq u32]: picture shown
	vFS      = 0x15 // json: file operation
	vFSData  = 0x16 // [id u32] + bytes of an upload
	vText    = 0x17 // text to type as Unicode characters

	codecH264 = 1
	codecAV1  = 2
	fmtPNG    = 1
	fmtJPEG   = 2
	maxMsg    = 8 << 20
)

func msg(typ byte, payload []byte) []byte {
	b := make([]byte, 5, 5+len(payload))
	binary.LittleEndian.PutUint32(b, uint32(1+len(payload)))
	b[4] = typ
	return append(b, payload...)
}

func jsonMsg(typ byte, v any) []byte {
	js, _ := json.Marshal(v)
	return msg(typ, js)
}

// readMsg reads one message.
func readMsg(r io.Reader, hdr []byte) (byte, []byte, error) {
	if _, err := io.ReadFull(r, hdr[:5]); err != nil {
		return 0, nil, err
	}
	n := binary.LittleEndian.Uint32(hdr[:4])
	if n < 1 || n > maxMsg {
		return 0, nil, errors.New("bad message length")
	}
	p := make([]byte, n-1)
	if _, err := io.ReadFull(r, p); err != nil {
		return 0, nil, err
	}
	return hdr[4], p, nil
}
