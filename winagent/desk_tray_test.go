package main

import (
	"context"
	"image"
	"image/png"
	"os"
	"sync"
	"testing"
	"time"
	"unsafe"
)

func TestNewChat(t *testing.T) {
	at := time.Now()
	logs := []logLine{{T: at, Kind: "chat-op", Text: "old"}, {T: at.Add(time.Second), Kind: "chat-me", Text: "mine"},
		{T: at.Add(2 * time.Second), Kind: "chat-op", Text: "new"}}
	if got := newChat(logs, at); len(got) != 1 || got[0].Text != "new" {
		t.Fatalf("%+v", got)
	}
}

// Shows the real icon and answer window (MCPDESK_UI=1; MCPDESK_SHOT=file.png saves a picture of the window).
func TestTrayReply(t *testing.T) {
	if os.Getenv("MCPDESK_UI") == "" {
		t.Skip("set MCPDESK_UI=1 to open windows")
	}
	var mu sync.Mutex
	var logs []logLine
	sent := make(chan string, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runTray(ctx, trayHost{
			title: "Удалённая помощь",
			state: func() (string, []logLine) {
				mu.Lock()
				defer mu.Unlock()
				return "ID 12 345 · подключено", append([]logLine(nil), logs...)
			},
			send: func(s string) error { sent <- s; return nil },
			open: func() {},
		})
	}()
	defer func() { cancel(); <-done }()
	time.Sleep(1500 * time.Millisecond)
	mu.Lock()
	logs = append(logs, logLine{T: time.Now(), Kind: "chat-op", Text: "Добрый день! Подключусь через 5 минут, не выключайте компьютер."})
	mu.Unlock()

	find := user32.NewProc("FindWindowW")
	var popup uintptr
	for i := 0; i < 50 && popup == 0; i++ {
		time.Sleep(100 * time.Millisecond)
		popup, _, _ = find.Call(uintptr(unsafe.Pointer(u16("mcp016deskReply"))), 0)
	}
	if popup == 0 {
		t.Fatal("no answer window for a new operator message")
	}
	input, _, _ := user32.NewProc("GetDlgItem").Call(popup, 102)
	procSendMessageW.Call(input, 0x000C, 0, uintptr(unsafe.Pointer(u16("Хорошо, жду")))) // WM_SETTEXT
	time.Sleep(500 * time.Millisecond)
	if p := os.Getenv("MCPDESK_SHOT"); p != "" {
		shootWindow(t, popup, p)
	}
	procPostMessageW.Call(popup, wmCommand, idSend, 0)
	select {
	case s := <-sent:
		if s != "Хорошо, жду" {
			t.Fatalf("sent %q", s)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the answer was not sent")
	}
	time.Sleep(300 * time.Millisecond)
	if w, _, _ := find.Call(uintptr(unsafe.Pointer(u16("mcp016deskReply"))), 0); w != 0 {
		t.Fatal("the window stayed after sending")
	}
}

func shootWindow(t *testing.T, hwnd uintptr, path string) {
	var r struct{ L, T, R, B int32 }
	user32.NewProc("GetWindowRect").Call(hwnd, uintptr(unsafe.Pointer(&r)))
	w, h := int(r.R-r.L), int(r.B-r.T)
	screen, _, _ := user32.NewProc("GetDC").Call(0)
	dc, _, _ := gdi32.NewProc("CreateCompatibleDC").Call(screen)
	hdr := struct {
		Size          uint32
		W, H          int32
		Planes, Bits  uint16
		Compression   uint32
		SizeImage     uint32
		XPPM, YPPM    int32
		Used, ImpUsed uint32
	}{W: int32(w), H: int32(-h), Planes: 1, Bits: 32}
	hdr.Size = uint32(unsafe.Sizeof(hdr))
	var bits unsafe.Pointer
	bmp, _, _ := gdi32.NewProc("CreateDIBSection").Call(dc, uintptr(unsafe.Pointer(&hdr)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if bmp == 0 {
		t.Fatal("CreateDIBSection")
	}
	gdi32.NewProc("SelectObject").Call(dc, bmp)
	user32.NewProc("PrintWindow").Call(hwnd, dc, 2)
	src := unsafe.Slice((*byte)(bits), w*h*4)
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for i := 0; i < len(src); i += 4 {
		img.Pix[i], img.Pix[i+1], img.Pix[i+2], img.Pix[i+3] = src[i+2], src[i+1], src[i], 255
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		t.Fatal(err)
	}
}
