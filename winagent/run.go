package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

const maxOutput = 32 << 20

var procCreateRestrictedToken = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")

// restrictedToken returns a copy of the agent's token with every privilege removed
// (no shutdown, debug, backup/restore, take-ownership, driver loading). Read-mode commands run with it.
func restrictedToken() (windows.Token, error) {
	var cur, out windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ASSIGN_PRIMARY, &cur); err != nil {
		return 0, err
	}
	defer cur.Close()
	const disableMaxPrivilege = 1
	r, _, e := procCreateRestrictedToken.Call(uintptr(cur), disableMaxPrivilege, 0, 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return 0, fmt.Errorf("CreateRestrictedToken: %v", e)
	}
	return out, nil
}

// lineTrimmer drops trailing blanks and CR from every line: PowerShell pads table rows to the full width.
type lineTrimmer struct {
	w   io.Writer
	buf []byte
}

func (t *lineTrimmer) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	for {
		i := bytes.IndexByte(t.buf, '\n')
		if i < 0 {
			break
		}
		line := append(bytes.TrimRight(t.buf[:i], " \t\r"), '\n')
		if _, err := t.w.Write(line); err != nil {
			return 0, err
		}
		t.buf = t.buf[i+1:]
	}
	if len(t.buf) > 64<<10 {
		if _, err := t.w.Write(t.buf); err != nil {
			return 0, err
		}
		t.buf = t.buf[:0]
	}
	return len(p), nil
}

func (t *lineTrimmer) Flush() {
	if len(t.buf) > 0 {
		_, _ = t.w.Write(bytes.TrimRight(t.buf, " \t\r"))
		t.buf = nil
	}
}

// capWriter stops a command that produces more output than anyone will read.
type capWriter struct {
	w      io.Writer
	n      *atomic.Int64
	cancel func()
}

func (c *capWriter) Write(p []byte) (int, error) {
	if c.n.Add(int64(len(p))) > maxOutput {
		c.cancel()
		return 0, errors.New("output limit")
	}
	return c.w.Write(p)
}

func encodePS(s string) string {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[i*2], b[i*2+1] = byte(c), byte(c>>8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// roGuard closes at run time what the text check cannot see: default parameters set through another variable
// path, and FileInfo.Replace, which shares its name with the string method.
const roGuard = `Remove-Variable -Name PSDefaultParameterValues -Scope Global -Force
New-Variable -Name PSDefaultParameterValues -Value $null -Option Constant,AllScope -Scope Global
Update-TypeData -TypeName System.IO.FileInfo -MemberType ScriptMethod -MemberName Replace -Value { throw 'Replace on a file is not allowed in read mode' } -Force
`

// runPS runs one command text in a fresh PowerShell and returns its exit code.
// The process tree lives in a job object and is killed when the call ends, times out or the gateway disconnects.
func (s *Server) runPS(ctx context.Context, src string, ro bool, stdout, stderr io.Writer) (int, error) {
	script := filepath.Join(s.workDir, "cmd-"+randHex(6)+".ps1")
	if err := os.WriteFile(script, append([]byte{0xEF, 0xBB, 0xBF}, src...), 0o600); err != nil {
		return 0, err
	}
	defer os.Remove(script)
	guard := ""
	if ro {
		guard = roGuard
	}
	wrapper := `$ProgressPreference='SilentlyContinue'
try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } catch {}
$OutputEncoding = New-Object Text.UTF8Encoding $false
$global:LASTEXITCODE = 0
` + guard + `try { & '` + strings.ReplaceAll(script, "'", "''") + `' | Out-String -Stream -Width 240 }
catch { [Console]::Error.WriteLine(($_ | Out-String).Trim()); exit 1 }
exit $LASTEXITCODE`
	cmd := exec.Command(s.cfg.PowerShell, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-OutputFormat", "Text", "-EncodedCommand", encodePS(wrapper))
	cmd.Dir = s.scratch
	role := "rw"
	attr := &syscall.SysProcAttr{HideWindow: true}
	if ro {
		role = "ro"
		tok, err := restrictedToken()
		if err != nil {
			return 0, err // fail closed: never run read mode with the full token
		}
		defer tok.Close()
		attr.Token = syscall.Token(tok)
	}
	cmd.SysProcAttr = attr
	cmd.Env = append(os.Environ(), "MCPWIN_ROLE="+role)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var total atomic.Int64
	trim := &lineTrimmer{w: stdout}
	cw := &capWriter{w: trim, n: &total, cancel: cancel}
	ce := &capWriter{w: stderr, n: &total, cancel: cancel}
	cmd.Stdout, cmd.Stderr = cw, ce

	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(job) // closing the job kills whatever is still running in it
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return 0, err
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err == nil {
		err = windows.AssignProcessToJobObject(job, h)
		_ = windows.CloseHandle(h)
	}
	if err != nil { // without the job nothing would stop the command's children
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return 0, fmt.Errorf("job object: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var werr error
	select {
	case werr = <-done:
	case <-ctx.Done():
		_ = windows.TerminateJobObject(job, 1)
		_ = cmd.Process.Kill()
		<-done
		trim.Flush()
		if total.Load() > maxOutput {
			return 124, errors.New("output limit (32 MiB) exceeded, command stopped")
		}
		return 124, errors.New("command stopped: time limit reached or the gateway disconnected")
	}
	trim.Flush()
	var ee *exec.ExitError
	if errors.As(werr, &ee) {
		return ee.ExitCode(), nil
	}
	return 0, werr
}
