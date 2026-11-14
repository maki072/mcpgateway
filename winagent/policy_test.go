package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These tests use the real PowerShell parser, as the service does.
func testAnalyzer(t *testing.T) *Analyzer {
	ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	if _, err := os.Stat(ps); err != nil {
		t.Skip("Windows PowerShell not found")
	}
	a, err := newAnalyzer(ps, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	return a
}

func TestReadOnly(t *testing.T) {
	a := testAnalyzer(t)
	allow := []string{
		`Get-Service | Where-Object {$_.Status -eq 'Running'} | Select-Object -First 5 Name`,
		`Get-ChildItem C:\Windows -Filter *.log | Sort-Object Length -Descending | Format-Table Name, Length`,
		`Get-WinEvent -LogName System -MaxEvents 20 | ? Level -le 3 | % { $_.Message.Split("\n")[0] }`,
		`Get-Content C:\inetpub\logs\x.log -Tail 50 | Select-String error`,
		`$p = Get-Process; $p | Measure-Object WS -Sum; [math]::Round(1.5)`,
		`ipconfig /all; netstat -ano; sc.exe query Spooler; reg query HKLM\SOFTWARE\Microsoft`,
		`"$env:COMPUTERNAME $(Get-Date -Format o)"`,
		`Get-CimInstance Win32_LogicalDisk | Select-Object DeviceID, @{n='FreeGB';e={[math]::Round($_.FreeSpace/1GB,1)}}`,
		`Test-Path C:\x; Test-NetConnection 10.0.0.1 -Port 443`,
	}
	for _, c := range allow {
		an, err := a.Analyze(c)
		if err != nil {
			t.Fatalf("%s: %v", c, err)
		}
		if err := checkRO(an, nil); err != nil {
			t.Errorf("should be allowed: %s: %v", c, err)
		}
	}
	deny := []string{
		`Remove-Item C:\x`, `rm C:\x`, `del x`, `Get-Content a > b`, `Get-Process | % Kill`, `(Get-Process -Id 1).Kill()`,
		`[IO.File]::Delete('C:\x')`, `iex 'rm x'`, `$c='Remove-Item'; & $c x`, `. C:\x.ps1`, `C:\tools\x.exe`,
		`Stop-Service W32Time`, `sc.exe stop W32Time`, `ipconfig /release`, `Start-Process calc`,
		`"$(Set-Content C:\x 1)"`, `New-Object Net.WebClient`, `(Get-Item C:\x).LastWriteTime = Get-Date`,
		`Microsoft.PowerShell.Management\Remove-Item x`, `function Get-X { rm x }; Get-X`, `cmd /c del x`,
		`Get-Service | Out-File C:\x`, `Test-ComputerSecureChannel -Rep`, `net user bob pass /add`, `net start Spooler`,
		`reg add HKLM\X`, `Restart-Computer`, `shutdown /r /t 0`, `${C:\x.txt} = 1`, `Get-ChildItem | foreach Delete`,
		`Get-Service @p`, `Get-Credential`, `[scriptblock]::Create('rm x').Invoke()`, `$x.Delete()`, `Get-Service |`,
		`netsh advfirewall set allprofiles state off`, `schtasks /delete /tn x`, `wevtutil cl System`,
		`Get-ChildItem | Tee-Object C:\x`, `$ExecutionContext.InvokeCommand.InvokeScript('rm x')`, `Add-Type -TypeDefinition 'x'`,
		`route delete 0.0.0.0`, `Invoke-WebRequest http://x -OutFile y`, `Set-Variable x 1`, `$env:PATH = 'x'`,
	}
	for _, c := range deny {
		an, err := a.Analyze(c)
		if err != nil {
			t.Fatalf("%s: %v", c, err)
		}
		if err := checkRO(an, nil); err == nil {
			t.Errorf("should be denied in read mode: %s", c)
		}
	}
}

func TestWriteLevels(t *testing.T) {
	a := testAnalyzer(t)
	self := []string{`C:\ProgramData\mcpwin`, `C:\Program Files\mcpwin`}
	cases := map[string]int{
		`Get-Service`:                                    lvOK,
		`Start-Service Spooler`:                          lvOK,
		`Set-Content C:\app\x.ini 'a=1'`:                 lvOK,
		`Restart-Service Spooler -WhatIf`:                lvOK,
		`cmd /c dir C:\`:                                 lvOK,
		`Restart-Service Spooler`:                        lvDisruptive,
		`Restart-Service Spooler -WhatIf:$false`:         lvDisruptive,
		`spsv Spooler`:                                   lvDisruptive,
		`Stop-Computer`:                                  lvDisruptive,
		`shutdown /s /t 0`:                               lvDisruptive,
		`taskkill /f /im x.exe`:                          lvDisruptive,
		`Get-ChildItem C:\Temp | Remove-Item`:            lvDisruptive,
		`[IO.File]::Delete('C:\x')`:                      lvDisruptive,
		`reg delete HKLM\SOFTWARE\X /f`:                  lvDisruptive,
		`Set-ItemProperty HKLM:\SOFTWARE\X -Name a 1`:    lvDisruptive,
		`netsh advfirewall set allprofiles state off`:    lvDisruptive,
		`Disable-NetAdapter Ethernet`:                    lvDisruptive,
		`net user bob /delete`:                           lvDisruptive,
		`Start-Process x.exe`:                            lvDisruptive,
		`powershell -File x.ps1`:                         lvDisruptive,
		`$c='Stop-Service'; & $c x`:                      lvDisruptive,
		`robocopy C:\a C:\b /MIR`:                        lvDisruptive,
		`Format-Volume -DriveLetter D`:                   lvForbidden,
		`Clear-Disk 1 -RemoveData`:                       lvForbidden,
		`iex 'Get-Date'`:                                 lvForbidden,
		`powershell -enc AAAA`:                           lvForbidden,
		`[scriptblock]::Create('x').Invoke()`:            lvForbidden,
		`vssadmin delete shadows /all /quiet`:            lvForbidden,
		`wevtutil cl Security`:                           lvForbidden,
		`Clear-EventLog System`:                          lvForbidden,
		`bcdedit /set {default} safeboot minimal`:        lvForbidden,
		`cmd /c "rd /s /q C:\"`:                          lvForbidden,
		`cmd /c format D: /q`:                            lvForbidden,
		`diskpart /s x.txt`:                              lvForbidden,
		`Stop-Service mcpwin`:                            lvForbidden,
		`sc.exe config mcpwin start= disabled`:           lvForbidden,
		`[IO.File]::Delete('C:\ProgramData\mcpwin\x')`:   lvForbidden,
		`Get-Content C:\ProgramData\mcpwin\host_ed25519`: lvForbidden,
		`Get-Service |`:                                  lvForbidden, // syntax error: nothing runs
	}
	for c, want := range cases {
		an, err := a.Analyze(c)
		if err != nil {
			t.Fatalf("%s: %v", c, err)
		}
		if v := classifyRW(c, an, self); v.Level != want {
			t.Errorf("%s: got %s (%s), want %s", c, levelName(v.Level), strings.Join(v.Why, "; "), levelName(want))
		}
	}
}

func TestTargets(t *testing.T) {
	a := testAnalyzer(t)
	dir := t.TempDir()
	cfg := &Config{DataDir: filepath.Join(dir, "data"), BackupMaxFileMB: 1, BackupMaxTreeMB: 1, BackupMaxTreeFiles: 3, BackupKeepDays: 1}
	s := &Server{cfg: cfg, exeDir: filepath.Join(dir, "exe"), winDir: os.Getenv("SystemRoot"), scratch: filepath.Join(dir, "data", "scratch"),
		protected: []string{os.Getenv("SystemRoot"), filepath.Join(dir, "keep")}}
	file := filepath.Join(dir, "a.txt")
	tree := filepath.Join(dir, "tree")
	_ = os.MkdirAll(tree, 0o700)
	_ = os.WriteFile(file, []byte("one"), 0o600)
	for _, n := range []string{"1", "2"} {
		_ = os.WriteFile(filepath.Join(tree, n), []byte(n), 0o600)
	}
	plan := func(cmd string) plan {
		an, err := a.Analyze(cmd)
		if err != nil {
			t.Fatal(err)
		}
		return s.planTargets(classifyRW(cmd, an, nil).Targets)
	}
	if p := plan(`$f='` + file + `'; Set-Content $f 'two'`); p.level != lvOK || len(p.items) != 1 {
		t.Errorf("overwrite through a constant variable: %+v", p)
	}
	if p := plan(`'x' > '` + file + `'`); len(p.items) != 1 {
		t.Errorf("redirection: %+v", p)
	}
	if p := plan(`Remove-Item '` + tree + `' -Recurse`); p.level != lvOK || len(p.items) != 1 {
		t.Errorf("small tree: %+v", p)
	}
	_ = os.WriteFile(filepath.Join(tree, "3"), []byte("3"), 0o600)
	_ = os.WriteFile(filepath.Join(tree, "4"), []byte("4"), 0o600)
	if p := plan(`Remove-Item '` + tree + `' -Recurse`); p.level != lvDisruptive {
		t.Errorf("tree over the backup limit must need allow_disruptive: %+v", p)
	}
	if p := plan(`Remove-Item '` + filepath.Join(dir, "keep") + `' -Recurse`); p.level != lvForbidden {
		t.Errorf("protected path: %+v", p)
	}
	if p := plan(`Remove-Item '` + filepath.Join(dir, "keep", "*") + `'`); p.level != lvForbidden {
		t.Errorf("wildcard under a protected path: %+v", p)
	}
	if p := plan(`Set-Content '` + filepath.Join(cfg.DataDir, "config.json") + `' x`); p.level != lvForbidden {
		t.Errorf("agent config: %+v", p)
	}
	if p := plan(`Remove-Item C:\`); p.level != lvForbidden {
		t.Errorf("drive root: %+v", p)
	}

	id, err := s.backup([]string{file, tree}, "test")
	if err != nil || id == "" {
		t.Fatalf("backup: %v", err)
	}
	_ = os.WriteFile(file, []byte("changed"), 0o600)
	_ = os.RemoveAll(tree)
	if _, err := s.restore(id); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if b, _ := os.ReadFile(file); string(b) != "one" {
		t.Errorf("file not restored: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(tree, "4")); string(b) != "4" {
		t.Errorf("tree not restored")
	}
}
