package main

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetPass(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.json")
	salt := []byte("0123456789abcdef")
	h, _ := hashPass("old-passphrase", salt, 100000)
	if err := os.WriteFile(path, []byte(`{"salt":"`+hex.EncodeToString(salt)+`","hash":"`+h+`","iter":100000,"totp_secret":"ABC"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := loadAuth(path)
	if err != nil && !strings.Contains(err.Error(), "accessible") { // windows has no unix modes
		t.Fatal(err)
	}
	if a == nil {
		a = &AuthFile{Salt: hex.EncodeToString(salt), Hash: h, Iter: 100000, TOTPSecret: "ABC"}
	}
	if !a.checkPass("old-passphrase") || a.checkPass("wrong") {
		t.Fatal("checkPass")
	}
	bak, err := a.setPass(path, "новый-пароль", dir)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(bak); !strings.Contains(string(b), h) {
		t.Fatal("backup does not hold the old hash")
	}
	if !a.checkPass("новый-пароль") || a.checkPass("old-passphrase") {
		t.Fatal("in-memory hash not updated")
	}
	if !a.verify("новый-пароль", "", true) {
		t.Fatal("verify after change")
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), `"totp_secret": "ABC"`) || strings.Contains(string(b), h) {
		t.Fatalf("file after change: %s", b)
	}
	// a write that fails leaves the file and the hash as they were
	if _, err := a.setPass(filepath.Join(dir, "missing.json"), "another-pass", dir); err == nil {
		t.Fatal("expected an error for a missing file")
	}
	if !a.checkPass("новый-пароль") {
		t.Fatal("hash changed after a failed write")
	}
}

func TestDeskHWClean(t *testing.T) {
	long := strings.Repeat("x", 500)
	hw := (&deskHW{CPU: "Intel\x07 " + long, Cores: -3, RAMMB: 1 << 30, GPU: []string{"a", "b", "c", "d", "e"},
		Disks: []deskDisk{{Name: "C:\x00junk", Total: 100, Free: 200}}}).clean()
	if strings.ContainsRune(hw.CPU, 7) || len([]rune(hw.CPU)) > 97 || hw.Cores != 0 || hw.RAMMB != 1<<24 || len(hw.GPU) != 4 {
		t.Fatalf("clean: %+v", hw)
	}
	if d := hw.Disks[0]; d.Free != 100 || len([]rune(d.Name)) > 5 {
		t.Fatalf("disk: %+v", d)
	}
}

func TestDropOthers(t *testing.T) {
	s := newUISessions()
	a, _ := s.create("")
	b, _ := s.create("")
	s.dropOthers(a)
	if s.get(a, "") == nil || s.get(b, "") != nil {
		t.Fatal("dropOthers")
	}
}

func TestDeskName(t *testing.T) {
	dir := t.TempDir()
	dc := &DeskCfg{AgentURL: "https://gw.test", Registry: filepath.Join(dir, "desk.json"), KnownHosts: filepath.Join(dir, "kh")}
	a := &App{cfg: &Config{Desk: dc}}
	a.desk = &deskHub{a: a, cfg: dc,
		agents: map[int]*deskAgent{11111: {ID: 11111}, 22222: {ID: 22222}}, byKey: map[string]int{}}
	if _, err := a.deskName(11111, "  Бухгалтер Ольга "); err != nil {
		t.Fatal(err)
	}
	if a.desk.agents[11111].Name != "Бухгалтер Ольга" {
		t.Fatalf("name = %q", a.desk.agents[11111].Name)
	}
	if _, err := a.deskName(22222, "бухгалтер ольга"); err == nil {
		t.Fatal("duplicate name accepted")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "desk.json")); !strings.Contains(string(b), "Бухгалтер Ольга") {
		t.Fatal("name not saved in the registry")
	}
	if _, err := a.deskName(11111, ""); err != nil || a.desk.agents[11111].Name != "" {
		t.Fatal("clearing the name")
	}
	if !strings.Contains(a.deskList(), "pc-22222") {
		t.Fatal("deskList")
	}
}

func TestDeskProject(t *testing.T) {
	dir := t.TempDir()
	dc := &DeskCfg{AgentURL: "https://gw.test", Registry: filepath.Join(dir, "desk.json"), KnownHosts: filepath.Join(dir, "kh")}
	a := &App{cfg: &Config{Desk: dc, Hosts: map[string]HostCfg{}}}
	a.desk = &deskHub{a: a, cfg: dc, agents: map[int]*deskAgent{11111: {ID: 11111}, 22222: {ID: 22222}},
		byKey: map[string]int{}, live: map[int]*deskLive{11111: {}}}
	if _, err := a.deskProject(11111, "Нет пробелам!"); err == nil {
		t.Fatal("bad project name accepted")
	}
	for _, id := range []int{11111, 22222} {
		if _, err := a.deskProject(id, " projects/TatProj "); err != nil {
			t.Fatal(err)
		}
	}
	h, err := a.host("pc-11111")
	if err != nil || h.Group != "tatproj" || h.LogNode != "projects/tatproj/pcs/pc-11111" {
		t.Fatalf("host: %+v %v", h, err)
	}
	if g := a.deskGroup("tatproj"); len(g) != 1 || g[0] != "pc-11111" { // 22222 is offline
		t.Fatalf("group: %v", g)
	}
	hs, err := a.resolveHosts([]string{"@tatproj"}, true)
	if err != nil || len(hs) != 1 {
		t.Fatalf("@tatproj: %v %v", hs, err)
	}
	if !strings.Contains(a.deskList(), "project=tatproj") {
		t.Fatal("deskList has no project")
	}
	if _, err := a.deskProject(11111, ""); err != nil || a.desk.agents[11111].Project != "" {
		t.Fatal("clearing the project")
	}
}
