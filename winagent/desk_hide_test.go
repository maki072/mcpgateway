package main

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHideBuild(t *testing.T) {
	js := `{"url":"https://gw.example","name":"secret","ro_keys":["k"],"rw_keys":["k"]}`
	img := append([]byte("MZ-body"), js...)
	img = binary.LittleEndian.AppendUint32(img, uint32(len(js)))
	img = append(img, deskMagic...)
	out, err := withHide(img)
	if err != nil {
		t.Fatal(err)
	}
	n := int(binary.LittleEndian.Uint32(out[len(out)-12:]))
	c, err := parseDeskConf(out[len(out)-12-n : len(out)-12])
	if err != nil || !c.Hide || c.Name != "" || c.wrap(" ", "") != "" || c.wrapHost(" ") != "" {
		t.Fatalf("%+v %v", c, err)
	}
	if !strings.HasPrefix(string(out), "MZ-body") {
		t.Fatal("body damaged")
	}
	c2, _ := parseDeskConf([]byte(js))
	if c2.Name != "secret" || c2.wrapHost(" ") != " gw.example:443" {
		t.Fatalf("%+v", c2)
	}
}

func TestRelayAllowed(t *testing.T) {
	for s, ok := range map[string]bool{"192.168.1.1": true, "10.2.3.4": true, "100.64.1.1": true, "169.254.1.1": true, "fd00::1": true,
		"127.0.0.1": false, "8.8.8.8": false, "::1": false, "224.0.0.1": false, "0.0.0.0": false} {
		if relayAllowed(net.ParseIP(s)) != ok {
			t.Errorf("relayAllowed(%s)", s)
		}
	}
}

// A full build carries the screen module before the configuration block; hiding the name must keep it.
func TestEmbeddedModuleHide(t *testing.T) {
	mod := []byte("MZ-module-bytes")
	js := `{"url":"https://gw.example","name":"secret"}`
	img := append([]byte("MZ-agent"), mod...)
	img = binary.LittleEndian.AppendUint32(img, uint32(len(mod)))
	img = append(img, viewMagic...)
	img = append(img, js...)
	img = binary.LittleEndian.AppendUint32(img, uint32(len(js)))
	img = append(img, deskMagic...)
	hidden, err := withHide(img)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{img, hidden} {
		p := filepath.Join(t.TempDir(), "a.exe")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := embeddedModule(p)
		if err != nil || string(got) != string(mod) {
			t.Fatalf("module %q %v", got, err)
		}
	}
	// a plain build has no module
	p := filepath.Join(t.TempDir(), "b.exe")
	plain := append([]byte("MZ-agent"), js...)
	plain = binary.LittleEndian.AppendUint32(plain, uint32(len(js)))
	plain = append(plain, deskMagic...)
	_ = os.WriteFile(p, plain, 0o600)
	if got, err := embeddedModule(p); got != nil || err != nil {
		t.Fatalf("plain build: %q %v", got, err)
	}
}

// The screen-consent question and the chat show no server name in the hidden version.
func TestHideViewAndChat(t *testing.T) {
	c, err := parseDeskConf([]byte(`{"url":"https://gw.example","name":"secret","hide":true,"ro_keys":["k"],"rw_keys":["k"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if title := "Удалённая помощь" + c.wrap(" — ", ""); title != "Удалённая помощь" {
		t.Fatalf("title %q", title)
	}
	// new user-facing code must use wrap()/wrapHost(), never the name or address directly
	for _, f := range []string{"desk_view.go", "desk_ui_chat.go", "desk_tray.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"conf.Name", "conf.host", "conf.URL"} {
			if strings.Contains(string(b), bad) {
				t.Errorf("%s uses %s: show it through wrap()/wrapHost()", f, bad)
			}
		}
	}
}

func TestIsCAD(t *testing.T) {
	for k, want := range map[string]bool{"ctrl+alt+del": true, "Ctrl + Alt + Delete": true, "ctrl+shift+esc": false} {
		if isCAD(InputAction{A: "key", Keys: k}) != want {
			t.Error(k)
		}
	}
	if isCAD(InputAction{A: "type", Keys: "ctrl+alt+del"}) {
		t.Error("type")
	}
}
