package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The window (an ordinary user) must read the service status and post commands, but not change the status.
func TestServicePublicDir(t *testing.T) {
	if isElevated() {
		t.Skip("run without administrator rights: the test checks what an ordinary user may do")
	}
	root, err := os.MkdirTemp("", "mcpdesk-pd")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ProgramData", root)
	defer func() {
		_ = exec.Command("icacls", root, "/reset", "/T", "/Q").Run() // we own it, so we may reset the ACL
		_ = os.RemoveAll(root)
	}()
	if err := os.MkdirAll(serviceDataDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ensurePublic(); err != nil {
		t.Fatal(err)
	}
	if _, ok := readServiceStatus(); !ok {
		t.Fatal("status is not readable by a user")
	}
	if err := os.WriteFile(statusFile(), []byte(`{"ID":1}`), 0o644); err == nil {
		t.Fatal("a user can overwrite the status")
	}
	if err := os.WriteFile(filepath.Join(publicDir(), "x.txt"), nil, 0o644); err == nil {
		t.Fatal("a user can create files in public")
	}
	seq0, _ := readServiceCmd()
	if err := sendServiceCmd("pause"); err != nil {
		t.Fatal("a user cannot post a command:", err)
	}
	seq, cmd := readServiceCmd()
	if cmd != "pause" || seq == "" || seq == seq0 {
		t.Fatalf("command = %q %q", seq, cmd)
	}
	if err := ensurePublic(); err != nil { // second call (service start) is a no-op
		t.Fatal(err)
	}
}

func TestShortcut(t *testing.T) {
	dir := t.TempDir()
	old := desktopDir
	desktopDir = func() string { return dir }
	defer func() { desktopDir = old }()
	if !strings.HasSuffix(shortcutPath(), shortcutName) {
		t.Fatal(shortcutPath())
	}
	if err := makeShortcut(); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("powershell", "-NoProfile", "-Command", "(New-Object -ComObject WScript.Shell).CreateShortcut("+psQuote(shortcutPath())+").TargetPath").Output()
	if err != nil || !strings.EqualFold(strings.TrimSpace(string(out)), deskServiceExe()) {
		t.Fatalf("target = %q (%v), want %s", out, err, deskServiceExe())
	}
	if d := old(); !strings.HasSuffix(strings.ToLower(d), `desktop`) {
		t.Fatalf("shared desktop = %q", d)
	}
}
