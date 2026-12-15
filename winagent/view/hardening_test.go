//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestDisplaysManyTimes(t *testing.T) {
	for i := 0; i < 2500; i++ {
		displays()
	}
}

// an antivirus or an indexer holds the old file open
func TestPutKeepsOldFile(t *testing.T) {
	for name, share := range map[string]uint32{"share delete": 7, "no share delete": 3} {
		p := filepath.Join(t.TempDir(), "doc.txt")
		_ = os.WriteFile(p, []byte("old"), 0o600)
		u16, _ := windows.UTF16PtrFromString(p)
		h, err := windows.CreateFile(u16, windows.GENERIC_READ, share, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		s := &session{done: make(chan struct{})}
		s.out = &writer{hiCh: make(chan []byte, 10)}
		fs := newFiles(s)
		fs.put(fsReq{ID: 1, Op: "put", Path: p, Size: 3, Over: true})
		fs.data([]byte{1, 0, 0, 0, 'n', 'e', 'w'})
		windows.CloseHandle(h)
		b, err := os.ReadFile(p)
		t.Logf("%s: %q %v", name, b, err)
		if err != nil {
			t.Error("neither the old nor the new file is left")
		}
	}
}

func TestPutKeepsForeignPart(t *testing.T) {
	p := filepath.Join(t.TempDir(), "doc.txt")
	_ = os.WriteFile(p+".part", []byte("user data"), 0o600)
	s := &session{done: make(chan struct{})}
	s.out = &writer{hiCh: make(chan []byte, 10)}
	fs := newFiles(s)
	fs.put(fsReq{ID: 1, Op: "put", Path: p, Size: 3})
	fs.closeAll()
	if b, _ := os.ReadFile(p + ".part"); string(b) != "user data" {
		t.Error("a user's file with the .part name was destroyed")
	}
}

// the operator's address (UPnP outside address, VPN address) must not reach the log shown on the PC
func TestDirectLogHasNoAddress(t *testing.T) {
	b, err := os.ReadFile("serve.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, "logf(") && strings.Contains(l, "прямое соединение") && strings.Contains(l, "%") {
			t.Errorf("direct-connection log line carries a value: %s", strings.TrimSpace(l))
		}
	}
}
