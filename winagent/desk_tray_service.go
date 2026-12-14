package main

// The service keeps a tray icon ("desk-tray") running for every signed-in user.

import (
	"context"
	"os"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func selfExe() string { p, _ := os.Executable(); return p }

type trayProcs struct {
	mu    sync.Mutex
	job   windows.Handle
	procs map[uint32]windows.Handle // session -> process
}

var serviceTrays = &trayProcs{procs: map[uint32]windows.Handle{}}

// running: this session has a live icon, so it will offer the answer window itself.
func (t *trayProcs) running(sid uint32) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	h, ok := t.procs[sid]
	if !ok {
		return false
	}
	if ev, _ := windows.WaitForSingleObject(h, 0); ev == uint32(windows.WAIT_TIMEOUT) {
		return true
	}
	windows.CloseHandle(h)
	delete(t.procs, sid)
	return false
}

// keep starts the missing icons every few seconds. They die with the service (a job object), so an update
// or removal of the program is not held up; windows they open are left alone.
func (t *trayProcs) keep(ctx context.Context, exe string) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return
	}
	var lim windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	lim.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | windows.JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK
	_, _ = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&lim)), uint32(unsafe.Sizeof(lim)))
	t.job = job
	defer windows.CloseHandle(job) // ends the icons
	for {
		for _, s := range listSessions() {
			if s.User != "" && s.Active && !t.running(s.ID) {
				t.start(s.ID, exe)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
}

func (t *trayProcs) start(sid uint32, exe string) {
	var tok windows.Token
	if windows.WTSQueryUserToken(sid, &tok) != nil {
		return
	}
	defer tok.Close()
	var env *uint16
	if windows.CreateEnvironmentBlock(&env, tok, false) != nil {
		return
	}
	defer windows.DestroyEnvironmentBlock(env)
	cmdline, _ := windows.UTF16PtrFromString(joinArgs([]string{exe, "desk-tray"}))
	desk, _ := windows.UTF16PtrFromString(`winsta0\default`)
	si := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})), Desktop: desk}
	var pi windows.ProcessInformation
	if windows.CreateProcessAsUser(tok, nil, cmdline, nil, nil, false, windows.CREATE_NO_WINDOW|windows.CREATE_UNICODE_ENVIRONMENT|windows.CREATE_SUSPENDED, env, nil, &si, &pi) != nil {
		return
	}
	_ = windows.AssignProcessToJobObject(t.job, pi.Process)
	_, _ = windows.ResumeThread(pi.Thread)
	windows.CloseHandle(pi.Thread)
	t.mu.Lock()
	t.procs[sid] = pi.Process
	t.mu.Unlock()
}
