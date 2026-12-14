//go:build windows

package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// view.html reads the picture after a 12-byte header and the mask: one message carries one picture.
func TestVideoBody(t *testing.T) {
	b := videoBody(codecH264, picture{[]byte{1, 2, 3}, true}, 640, 360, 7, []byte{5, 6})
	le := binary.LittleEndian
	if b[0] != codecH264 || b[1] != 1 || le.Uint16(b[2:]) != 640 || le.Uint16(b[4:]) != 360 ||
		le.Uint32(b[6:]) != 7 || le.Uint16(b[10:]) != 2 || !bytes.Equal(b[12:], []byte{5, 6, 1, 2, 3}) {
		t.Fatalf("% x", b)
	}
}
