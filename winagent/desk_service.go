package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func deskServiceExe() string {
	return filepath.Join(os.Getenv("ProgramFiles"), "mcp016desk", "mcp016desk.exe")
}

// The window of any user reads the service status from public\ (Users: read, inherited, so a
// replaced status.json stays readable) and asks for actions through public\cmd.txt, the only file
// there that users may write. The service only reads that file.
func publicDir() string  { return filepath.Join(serviceDataDir(), "public") }
func statusFile() string { return filepath.Join(publicDir(), "status.json") }
func cmdFile() string    { return filepath.Join(publicDir(), "cmd.txt") }

// ServiceStatus is what the service tells the window (holds no secrets).
type ServiceStatus struct {
	DeskState
	Log     []logLine
	Updated time.Time
}

func (d *Desk) writeServiceStatus() {
	st, logs := d.snapshot()
	if len(logs) > 80 {
		logs = logs[len(logs)-80:]
	}
	b, _ := json.Marshal(ServiceStatus{DeskState: st, Log: logs, Updated: time.Now()})
	p := statusFile()
	tmp := p + ".tmp"
	if os.WriteFile(tmp, b, 0o644) == nil {
		_ = os.Rename(tmp, p)
	}
}

// privateDir makes sure that dir belongs to administrators and that only they and SYSTEM have access. Any user
// may create folders in %ProgramData%, so one that somebody else prepared is moved aside, not adopted: its owner
// could give himself access again at any time. owner is an SDDL account ("BA").
func privateDir(dir, owner string) error {
	const acl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	want, err := windows.SecurityDescriptorFromString("O:" + owner + acl)
	if err != nil {
		return err
	}
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode().IsDir() && privateOwner(dir, want) {
			return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, daclOf(want), nil)
		}
		if err := os.Rename(dir, fmt.Sprintf("%s.foreign-%d", dir, time.Now().Unix())); err != nil {
			return fmt.Errorf("папка %s создана не администратором: %w", dir, err)
		}
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: want}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return windows.CreateDirectory(p, sa) // owner and access from the first moment
}

func daclOf(sd *windows.SECURITY_DESCRIPTOR) *windows.ACL { a, _, _ := sd.DACL(); return a }

// privateOwner: the directory is owned by want's owner or SYSTEM and grants access to nobody but administrators.
func privateOwner(dir string, want *windows.SECURITY_DESCRIPTOR) bool {
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	o, _, err := sd.Owner()
	w, _, err2 := want.Owner()
	if err != nil || err2 != nil || !(o.Equals(w) || o.IsWellKnown(windows.WinLocalSystemSid)) {
		return false
	}
	a, _, err := sd.DACL()
	if err != nil || a == nil {
		return false
	}
	for i := uint32(0); i < uint32(a.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(a, i, &ace) != nil {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !(sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)) {
			return false
		}
	}
	return true
}

// ensurePublic creates public with its permissions (installer, and a service updated in place).
func ensurePublic() error {
	if _, err := os.Stat(cmdFile()); err == nil {
		return nil
	}
	pub := publicDir()
	if err := os.MkdirAll(pub, 0o755); err != nil {
		return err
	}
	_ = os.WriteFile(statusFile(), []byte("{}"), 0o644)
	if err := os.WriteFile(cmdFile(), nil, 0o644); err != nil {
		return err
	}
	if err := run("icacls", cmdFile(), "/grant", "*S-1-5-32-545:(R,W)"); err != nil {
		return err
	}
	return run("icacls", pub, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX")
}

func readServiceStatus() (ServiceStatus, bool) {
	var s ServiceStatus
	b, err := os.ReadFile(statusFile())
	if err != nil || json.Unmarshal(b, &s) != nil {
		return s, false
	}
	return s, true
}

// sendServiceCmd: pause | resume | diag | reconnect. A fresh sequence number makes each request unique.
func sendServiceCmd(cmd string) error {
	return os.WriteFile(cmdFile(), []byte(fmt.Sprintf("%d %s", time.Now().UnixNano(), cmd)), 0o644)
}

func readServiceCmd() (seq, cmd string) {
	b, _ := readSmallBytes(cmdFile(), 8<<10)
	seq, cmd, _ = strings.Cut(strings.TrimSpace(string(b)), " ")
	return
}

func readSmallBytes(p string, max int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}

// serviceCmds carries out what the window asks; requests seen before the service started are ignored.
func (d *Desk) serviceCmds(ctx context.Context) {
	last, _ := readServiceCmd()
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
		seq, cmd := readServiceCmd()
		if seq == "" || seq == last {
			continue
		}
		last = seq
		if t, ok := strings.CutPrefix(cmd, "chat "); ok {
			if err := d.sendChat(t, false); err != nil {
				d.addLog("warn", err.Error())
			}
			continue
		}
		switch cmd {
		case "call":
			if err := d.sendChat("", true); err != nil {
				d.addLog("warn", err.Error())
			}
		case "pause":
			d.setPaused(true)
			d.addLog("info", "доступ приостановлен пользователем")
		case "resume":
			d.setPaused(false)
			d.addLog("info", "доступ возобновлён пользователем")
		case "diag":
			if st, _ := d.snapshot(); !st.DiagBusy {
				resetProxyCache()
				go d.runDiag(ctx)
			}
		case "reconnect":
			d.reconnect()
		}
	}
}

// serviceState: "" = not installed, else running / stopped / starting...
func serviceState() string {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return ""
	}
	defer windows.CloseServiceHandle(m)
	name, _ := windows.UTF16PtrFromString(deskSvcName)
	h, err := windows.OpenService(m, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return ""
	}
	defer windows.CloseServiceHandle(h)
	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(h, &st); err != nil {
		return "unknown"
	}
	switch st.CurrentState {
	case windows.SERVICE_RUNNING:
		return "running"
	case windows.SERVICE_STOPPED:
		return "stopped"
	}
	return "starting"
}

func copyFileTo(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".new"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err = io.Copy(out, in); err == nil {
		err = out.Close()
	} else {
		out.Close()
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	_ = os.Remove(dst + ".old")
	if _, serr := os.Stat(dst); serr == nil {
		if err := os.Rename(dst, dst+".old"); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	return os.Rename(tmp, dst)
}

// deskInstallService copies the program and its identity to machine-wide places and registers the service.
func deskInstallService(exe, fromData string) error {
	if !isElevated() {
		return errors.New("нужны права администратора")
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(deskSvcName); err == nil { // upgrade: stop the old one first
		_, _ = s.Control(svc.Stop)
		for i := 0; i < 40; i++ {
			if st, err := s.Query(); err != nil || st.State == svc.Stopped {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
		s.Close()
	}
	dst := deskServiceExe()
	if !samePath(exe, dst) {
		if err := copyFileTo(exe, dst); err != nil {
			return fmt.Errorf("copy program: %w", err)
		}
	}
	dd := serviceDataDir()
	if err := privateDir(dd, "BA"); err != nil {
		return err
	}
	if !samePath(fromData, dd) {
		for _, f := range []string{"host_ed25519", "id.txt", "consent.txt"} {
			if _, err := os.Stat(filepath.Join(fromData, f)); err == nil {
				if err := copyFileTo(filepath.Join(fromData, f), filepath.Join(dd, f)); err != nil {
					return err
				}
			}
		}
	}
	if err := ensurePublic(); err != nil {
		return err
	}
	id := readSmall(filepath.Join(dd, "id.txt"))
	desc := "Удалённая помощь: доступ оператора через сервер помощи (mcp016desk). ID " + id
	s, err := m.OpenService(deskSvcName)
	if err != nil {
		s, err = m.CreateService(deskSvcName, dst, mgr.Config{StartType: mgr.StartAutomatic, DisplayName: "Удалённая помощь 016 (mcp016desk)", Description: desc}, "desk-service")
		if err != nil {
			return fmt.Errorf("create service: %w", err)
		}
	} else {
		c, _ := s.Config()
		c.Description = desc
		c.BinaryPathName = `"` + dst + `" desk-service`
		_ = s.UpdateConfig(c)
	}
	defer s.Close()
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}, {Type: mgr.ServiceRestart, Delay: 30 * time.Second}, {Type: mgr.ServiceRestart, Delay: time.Minute}}, 3600)
	_ = os.Remove(filepath.Join(dd, "shortcut.done"))
	shortcutOnce()
	return s.Start()
}

// deskUninstallService removes the service, its identity and the program copy; backups and the audit log stay.
func deskUninstallService(self bool) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(deskSvcName); err == nil {
		if !self {
			_, _ = s.Control(svc.Stop)
			for i := 0; i < 40; i++ {
				if st, err := s.Query(); err != nil || st.State == svc.Stopped {
					break
				}
				time.Sleep(250 * time.Millisecond)
			}
		}
		err = s.Delete()
		s.Close()
		if err != nil {
			return err
		}
	}
	dd := serviceDataDir()
	for _, f := range []string{"host_ed25519", "id.txt", "consent.txt"} {
		_ = os.Remove(filepath.Join(dd, f))
	}
	_ = os.RemoveAll(publicDir())
	exe := deskServiceExe()
	for _, f := range []string{exe, exe + ".old"} {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			p, _ := windows.UTF16PtrFromString(f)
			_ = windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
		}
	}
	_ = os.Remove(filepath.Dir(exe))
	if p := shortcutPath(); p != "" {
		_ = os.Remove(p)
	}
	_ = os.Remove(filepath.Join(dd, "shortcut.done"))
	return nil
}

type deskService struct{ conf *DeskConf }

func (h *deskService) Execute(_ []string, r <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	exe, _ := os.Executable()
	d, err := newDesk(h.conf, true, serviceDataDir(), exe)
	if err != nil {
		_ = os.WriteFile(filepath.Join(serviceDataDir(), "start-error.txt"), []byte(time.Now().Format(time.RFC3339)+" "+err.Error()+"\r\n"), 0o600)
		return true, 1
	}
	_ = ensurePublic()
	go shortcutOnce()
	cleanupOld(exe)
	ctx, cancel := context.WithCancel(context.Background())
	stop := make(chan struct{})
	go d.keepAwake(stop)
	go d.serviceCmds(ctx)
	go serviceTrays.keep(ctx, exe)
	go func() { // keep the status file for the window fresh
		for {
			d.writeServiceStatus()
			select {
			case <-ctx.Done():
				return
			case <-d.notify:
			case <-time.After(30 * time.Second):
			}
		}
	}()
	done := make(chan struct{})
	go func() { d.run(ctx, true); close(done) }()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			st <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			st <- svc.Status{State: svc.StopPending}
			cancel()
			close(stop)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
			}
			d.update(func(s *DeskState) { s.Link = linkStopped })
			d.writeServiceStatus()
			return false, 0
		}
	}
	cancel()
	return false, 0
}

func cmdDeskService(conf *DeskConf) error {
	if is, _ := svc.IsWindowsService(); !is {
		return errors.New("desk-service is started by Windows (use the window version, or 'service install')")
	}
	return svc.Run(deskSvcName, &deskService{conf: conf})
}

// cmdDesk is the window version: what the user gets by double-clicking the downloaded program.
func cmdDesk(conf *DeskConf, args []string) error {
	fs := flag.NewFlagSet("desk", flag.ContinueOnError)
	dataDir := fs.String("data", userDataDir(), "data directory")
	takeover := fs.Bool("takeover", false, "take over the id from a running copy")
	noElevate := fs.Bool("noelevate", false, "do not ask for administrator rights at start")
	install := fs.Bool("install-service", false, "install the service (elevated helper of the window)")
	uninstall := fs.Bool("uninstall-service", false, "remove the service (elevated helper of the window)")
	headless := fs.Bool("headless", false, "no window: link only, events on stdout (tests, debugging)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	exe, _ := os.Executable()
	if *install || *uninstall { // short elevated run started from the window's button
		var err error
		if *install {
			err = deskInstallService(exe, *dataDir)
		} else {
			err = deskUninstallService(false)
		}
		if err != nil {
			_ = os.WriteFile(filepath.Join(*dataDir, "service-error.txt"), []byte(err.Error()), 0o600)
			return err
		}
		_ = os.Remove(filepath.Join(*dataDir, "service-error.txt"))
		return nil
	}
	if *headless {
		return runHeadless(conf, *dataDir, exe, *takeover)
	}
	cleanupOld(exe)
	if !isElevated() && !*noElevate && !*takeover && serviceState() == "" {
		// ask for administrator rights once at start; a refusal is fine
		err := runElevated(exe, []string{"desk", "-data", *dataDir, "-noelevate"})
		if err == nil {
			return nil // the elevated window takes over
		}
		if !uacCancelled(err) {
			fmt.Fprintln(os.Stderr, "UAC:", err)
		}
	}
	d, err := newDesk(conf, false, *dataDir, exe)
	if err != nil {
		return err
	}
	ui, err := newConsoleUI(d)
	if err != nil {
		return err
	}
	defer ui.close()
	if !ui.consent() {
		return nil
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	for !ui.quit {
		if serviceState() != "" {
			if !ui.serviceMode(ctx) {
				return nil
			}
			*takeover = true
		}
		link, stopLink := context.WithCancel(ctx)
		stop := make(chan struct{})
		go d.keepAwake(stop)
		done := make(chan struct{})
		go func() { d.run(link, *takeover); close(done) }()
		trayDone := make(chan struct{})
		go func() { d.windowTray(link); close(trayDone) }()
		toService := ui.loop(link)
		stopLink()
		close(stop)
		<-done
		<-trayDone // takes the icon away
		if !toService {
			return nil
		}
		*takeover = true // when the service goes away, take the id back without waiting
	}
	return nil
}

func atoi(s string) int { n, _ := strconv.Atoi(strings.TrimSpace(s)); return n }

// runHeadless keeps the link without a console window and prints state changes and the log.
func runHeadless(conf *DeskConf, dataDir, exe string, takeover bool) error {
	d, err := newDesk(conf, false, dataDir, exe)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	go d.run(ctx, takeover)
	seen, lastLink := 0, deskLink(-1)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-d.notify:
		case <-time.After(5 * time.Second):
		}
		st, logs := d.snapshot()
		if st.Link != lastLink {
			lastLink = st.Link
			fmt.Printf("link=%d id=%05d err=%q\n", st.Link, st.ID, st.LinkErr)
		}
		for _, l := range logs[min(seen, len(logs)):] {
			fmt.Printf("%s %s %s\n", l.T.Format("15:04:05"), l.Kind, l.Text)
		}
		seen = len(logs)
	}
}

const shortcutName = "Удалённая помощь 016.lnk"

// shortcutPath: the desktop shared by all users (the service serves whoever sits at the PC).
var desktopDir = func() string {
	dir, _ := windows.KnownFolderPath(windows.FOLDERID_PublicDesktop, 0)
	return dir
}

func shortcutPath() string {
	if d := desktopDir(); d != "" {
		return filepath.Join(d, shortcutName)
	}
	return ""
}

func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// makeShortcut puts a shortcut to the installed program on the shared desktop: it opens the window,
// which shows the service's ID and state.
func makeShortcut() error {
	lnk, exe := shortcutPath(), deskServiceExe()
	if lnk == "" {
		return errors.New("no shared desktop folder")
	}
	script := "$s=(New-Object -ComObject WScript.Shell).CreateShortcut(" + psQuote(lnk) + ");" +
		"$s.TargetPath=" + psQuote(exe) + ";$s.WorkingDirectory=" + psQuote(filepath.Dir(exe)) + ";" +
		"$s.IconLocation=" + psQuote(exe+",0") + ";$s.Description=" + psQuote("Удалённая помощь: ваш ID и состояние подключения") + ";$s.Save()"
	return run("powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
}

// shortcutOnce: a service installed by an older version adds the shortcut once; if the user
// deletes it, it stays deleted.
func shortcutOnce() {
	mark := filepath.Join(serviceDataDir(), "shortcut.done")
	if _, err := os.Stat(mark); err == nil {
		return
	}
	if makeShortcut() == nil {
		_ = os.WriteFile(mark, []byte(time.Now().Format(time.RFC3339)), 0o600)
	}
}
