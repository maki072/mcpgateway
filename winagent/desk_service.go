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

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func deskServiceExe() string {
	return filepath.Join(os.Getenv("ProgramFiles"), "mcpdesk", "mcpdesk.exe")
}

func statusFile() string { return filepath.Join(serviceDataDir(), "status.json") }

// ServiceStatus is what the service tells the window (readable by everyone; holds no secrets).
type ServiceStatus struct {
	ID       int       `json:"id"`
	Online   bool      `json:"online"`
	Reason   string    `json:"reason"`
	Sessions int       `json:"sessions"`
	Updated  time.Time `json:"updated"`
	Gateway  string    `json:"gateway"`
}

func (d *Desk) writeServiceStatus() {
	st, _ := d.snapshot()
	b, _ := json.Marshal(ServiceStatus{ID: st.ID, Online: st.Link == linkOnline, Reason: st.LinkErr, Sessions: st.Sessions, Updated: time.Now(), Gateway: d.conf.Name})
	p := statusFile()
	tmp := p + ".tmp"
	if os.WriteFile(tmp, b, 0o644) == nil {
		_ = os.Rename(tmp, p)
	}
}

func readServiceStatus() (ServiceStatus, bool) {
	var s ServiceStatus
	b, err := os.ReadFile(statusFile())
	if err != nil || json.Unmarshal(b, &s) != nil {
		return s, false
	}
	return s, true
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
	if err := os.MkdirAll(dd, 0o700); err != nil {
		return err
	}
	if err := run("icacls", dd, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"); err != nil {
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
	// the window of any user may read the status (id, online) - nothing secret in it
	_ = os.WriteFile(statusFile(), []byte("{}"), 0o644)
	_ = run("icacls", statusFile(), "/grant", "*S-1-5-32-545:R")
	id := readSmall(filepath.Join(dd, "id.txt"))
	desc := "Удалённая помощь: доступ оператора через сервер помощи (mcpdesk). ID " + id
	s, err := m.OpenService(deskSvcName)
	if err != nil {
		s, err = m.CreateService(deskSvcName, dst, mgr.Config{StartType: mgr.StartAutomatic, DisplayName: "Удалённая помощь (mcpdesk)", Description: desc}, "desk-service")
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
	for _, f := range []string{"host_ed25519", "status.json", "id.txt", "consent.txt"} {
		_ = os.Remove(filepath.Join(dd, f))
	}
	exe := deskServiceExe()
	for _, f := range []string{exe, exe + ".old"} {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			p, _ := windows.UTF16PtrFromString(f)
			_ = windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
		}
	}
	_ = os.Remove(filepath.Dir(exe))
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
	cleanupOld(exe)
	ctx, cancel := context.WithCancel(context.Background())
	stop := make(chan struct{})
	go d.keepAwake(stop)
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
	stop := make(chan struct{})
	defer close(stop)
	if st := serviceState(); st != "" {
		ui.serviceMode(ctx)
		return nil
	}
	go d.keepAwake(stop)
	go d.run(ctx, *takeover)
	ui.loop(ctx, cancel)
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
