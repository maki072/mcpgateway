package main

import (
	"encoding/binary"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Two links, normal and hidden; with view_binary both carry the screen module.
func TestDeskBuildVariants(t *testing.T) {
	d := t.TempDir()
	agent, view := filepath.Join(d, "agent.exe"), filepath.Join(d, "view.exe")
	_ = os.WriteFile(agent, []byte("MZ-agent"), 0o600)
	_ = os.WriteFile(view, []byte("MZ-view-module"), 0o600)
	h := &deskHub{cfg: &DeskCfg{Binary: agent, AgentURL: "https://gw.example/agent", Name: "secret-gw"}, roPub: "ro", rwPub: "rw",
		dlTimes: map[string][]time.Time{}}

	get := func(path string) (int, []byte) {
		rr := httptest.NewRecorder()
		h.handleDownload(rr, httptest.NewRequest("GET", path, nil))
		return rr.Code, rr.Body.Bytes()
	}
	if c, b := get("/dl/mcp016desk.exe"); c != 200 || strings.Contains(string(b), "MCPVIEW1") {
		t.Fatalf("download without view_binary: %d", c)
	}
	h.cfg.ViewBinary = view
	for path, want := range map[string][2]bool{"/dl/mcp016desk.exe": {false, true}, "/dl/help.exe": {true, true},
		"/dl/mcp016desk-full.exe": {false, true}, "/dl/help-full.exe": {true, true}} {
		c, b := get(path)
		if c != 200 || string(b[len(b)-8:]) != "MCPDESK1" {
			t.Fatalf("%s: %d", path, c)
		}
		n := int(binary.LittleEndian.Uint32(b[len(b)-12:]))
		var conf map[string]any
		if err := json.Unmarshal(b[len(b)-12-n:len(b)-12], &conf); err != nil {
			t.Fatal(err)
		}
		if conf["hide"] != want[0] {
			t.Errorf("%s: hide=%v", path, conf["hide"])
		}
		rest := b[:len(b)-12-n]
		hasMod := string(rest[len(rest)-8:]) == "MCPVIEW1"
		if hasMod != want[1] {
			t.Errorf("%s: module=%v", path, hasMod)
		}
		if hasMod {
			m := int(binary.LittleEndian.Uint32(rest[len(rest)-12:]))
			if string(rest[len(rest)-12-m:len(rest)-12]) != "MZ-view-module" || string(rest[:len(rest)-12-m]) != "MZ-agent" {
				t.Errorf("%s: module block damaged", path)
			}
		}
	}
	// the page lists both sums and only the two links
	rr := httptest.NewRecorder()
	h.handlePage(rr, httptest.NewRequest("GET", "/", nil))
	page := rr.Body.String()
	if strings.Count(page, "SHA-256") != 2 || strings.Contains(page, "-full.exe") || strings.Contains(page, "недоступно") {
		t.Fatalf("page: %s", page)
	}
}

func TestOpAppURL(t *testing.T) {
	for host, want := range map[string]string{
		"gw.example:29443": "https://gw.example:29443/ui/",
		"gw.example":       "https://gw.example/ui/",
		"bad host/x":       "https://pub.example/ui/",
		"":                 "https://pub.example/ui/",
	} {
		if got := opAppURL("https://pub.example/", host); got != want {
			t.Errorf("%q: %s", host, got)
		}
	}
}
