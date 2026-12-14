// mcpwin: a Windows service that lets the mcpgw gateway manage this host over SSH,
// with a read-only key, a guarded read-write key, backups before changes and an audit log.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	version = "0.4.0"
	// verMark lets the gateway read which version the exe it serves is (automatic updates).
	verMark = "MCPWINVER=" + version + ";"
	svcName = "mcpwin"
	fwRule  = "mcpwin (mcpgw gateway)"
)

func usage() {
	fmt.Fprint(os.Stderr, `mcpwin `+version+`
  mcpwin install -allow-from <gateway ip> -ro-key "<pub>" -rw-key "<pub>" [-listen :2222]
                              install or upgrade the service (run as administrator)
  mcpwin uninstall            remove the service and the firewall rule (data is kept)
  mcpwin run [-config path]   run in the foreground
  mcpwin check [-config path] <command>   show how a command would be judged
  mcpwin fingerprint [-config path]       host key fingerprint and known_hosts line
  mcpwin version
`)
	os.Exit(2)
}

func main() {
	if len(os.Args) >= 2 && os.Args[1] == "desk-helper" {
		os.Exit(cmdDeskHelper(os.Args[2:]))
	}
	self, _ := os.Executable()
	conf, cerr := readDeskConf(self)
	if len(os.Args) < 2 || os.Args[1] == "desk" || os.Args[1] == "desk-service" || os.Args[1] == "desk-tray" || strings.HasPrefix(os.Args[1], "-") {
		if conf == nil {
			if cerr != nil {
				fmt.Fprintln(os.Stderr, "mcp016desk: configuration:", cerr)
				os.Exit(1)
			}
			if len(os.Args) < 2 {
				usage()
			}
			fmt.Fprintln(os.Stderr, "mcp016desk: this copy has no gateway configuration; download it from the gateway page")
			os.Exit(1)
		}
		var err error
		if len(os.Args) >= 2 && os.Args[1] == "desk-service" {
			err = cmdDeskService(conf)
		} else if len(os.Args) >= 2 && os.Args[1] == "desk-tray" {
			err = cmdDeskTray(conf)
		} else {
			args := os.Args[1:]
			if len(args) > 0 && args[0] == "desk" {
				args = args[1:]
			}
			err = cmdDesk(conf, args)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "mcp016desk:", err)
			fmt.Fprintln(os.Stderr, "Нажмите Enter, чтобы закрыть окно.")
			var b [1]byte
			_, _ = os.Stdin.Read(b[:])
			os.Exit(1)
		}
		return
	}
	var err error
	switch os.Args[1] {
	case "run":
		err = cmdRun(os.Args[2:])
	case "install":
		err = cmdInstall(os.Args[2:])
	case "uninstall":
		err = cmdUninstall()
	case "check":
		err = cmdCheck(os.Args[2:])
	case "fingerprint":
		err = cmdFingerprint(os.Args[2:])
	case "version":
		fmt.Println(strings.TrimSuffix(strings.TrimPrefix(verMark, "MCPWINVER="), ";"))
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcpwin:", err)
		os.Exit(1)
	}
}

func configFlag(fs *flag.FlagSet) *string {
	return fs.String("config", filepath.Join(defaultDataDir(), "config.json"), "config file")
}

type service struct{ cfgPath string }

func (h *service) Execute(_ []string, r <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	cfg, err := loadConfig(h.cfgPath)
	var s *Server
	if err == nil {
		s, err = newServer(cfg)
	}
	if err != nil {
		_ = os.WriteFile(filepath.Join(filepath.Dir(h.cfgPath), "start-error.txt"), []byte(time.Now().Format(time.RFC3339)+" "+err.Error()+"\r\n"), 0o600)
		return true, 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.serve(ctx) }()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		case err := <-done:
			cancel()
			if err != nil {
				_ = os.WriteFile(filepath.Join(filepath.Dir(h.cfgPath), "start-error.txt"), []byte(time.Now().Format(time.RFC3339)+" "+err.Error()+"\r\n"), 0o600)
				return true, 2
			}
			return false, 0
		}
	}
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := configFlag(fs)
	_ = fs.Parse(args)
	if is, _ := svc.IsWindowsService(); is {
		return svc.Run(svcName, &service{cfgPath: *cfgPath})
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	s, err := newServer(cfg)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	fmt.Fprintf(os.Stderr, "mcpwin %s listening on %s\n", version, cfg.Listen)
	return s.serve(ctx)
}

func cmdCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	cfgPath := configFlag(fs)
	_ = fs.Parse(args)
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	s, err := newServer(cfg)
	if err != nil {
		return err
	}
	defer s.an.Close()
	out, err := s.check(strings.Join(fs.Args(), " "))
	fmt.Print(out)
	return err
}

func fingerprint(dataDir string) (string, string, error) {
	signer, err := loadHostKey(dataDir)
	if err != nil {
		return "", "", err
	}
	pub := signer.PublicKey()
	return ssh.FingerprintSHA256(pub), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), nil
}

func cmdFingerprint(args []string) error {
	fs := flag.NewFlagSet("fingerprint", flag.ExitOnError)
	cfgPath := configFlag(fs)
	_ = fs.Parse(args)
	fp, line, err := fingerprint(filepath.Dir(*cfgPath))
	if err != nil {
		return err
	}
	fmt.Printf("%s\nknown_hosts: [<address>]:<port> %s\n", fp, line)
	return nil
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func stopService(m *mgr.Mgr) {
	s, err := m.OpenService(svcName)
	if err != nil {
		return
	}
	defer s.Close()
	if _, err := s.Control(svc.Stop); err != nil {
		return
	}
	for i := 0; i < 40; i++ {
		if st, err := s.Query(); err != nil || st.State == svc.Stopped {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func cmdInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	listen := fs.String("listen", ":2222", "listen address")
	allow := fs.String("allow-from", "", "gateway address(es), comma separated (IP or CIDR)")
	roKey := fs.String("ro-key", "", "gateway read-only public key (authorized_keys line)")
	rwKey := fs.String("rw-key", "", "gateway read-write public key (authorized_keys line)")
	_ = fs.Parse(args)

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("cannot reach the service manager (run as administrator): %v", err)
	}
	defer m.Disconnect()

	dataDir := defaultDataDir()
	cfgPath := filepath.Join(dataDir, "config.json")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	// only SYSTEM and Administrators may see or change the agent's data
	if err := run("icacls", dataDir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"); err != nil {
		return err
	}
	if _, err := os.Stat(cfgPath); errors.Is(err, os.ErrNotExist) {
		c := Config{Listen: *listen}
		for _, a := range strings.Split(*allow, ",") {
			if a = strings.TrimSpace(a); a != "" {
				c.AllowFrom = append(c.AllowFrom, a)
			}
		}
		if *roKey != "" {
			c.ROKeys = []string{*roKey}
		}
		if *rwKey != "" {
			c.RWKeys = []string{*rwKey}
		}
		if len(c.AllowFrom) == 0 || len(c.ROKeys)+len(c.RWKeys) == 0 {
			return errors.New("first install needs -allow-from and at least one of -ro-key / -rw-key")
		}
		b, _ := json.MarshalIndent(map[string]any{"listen": c.Listen, "allow_from": c.AllowFrom, "ro_keys": c.ROKeys, "rw_keys": c.RWKeys}, "", "  ")
		if err := os.WriteFile(cfgPath, b, 0o600); err != nil {
			return err
		}
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}

	stopService(m)
	self, _ := os.Executable()
	dstDir := filepath.Join(os.Getenv("ProgramFiles"), "mcpwin")
	dst := filepath.Join(dstDir, "mcpwin.exe")
	if !samePath(self, dst) {
		if err := os.MkdirAll(dstDir, 0o755); err != nil {
			return err
		}
		in, err := os.Open(self)
		if err != nil {
			return err
		}
		out, err := os.Create(dst)
		if err != nil {
			in.Close()
			return err
		}
		_, err = io.Copy(out, in)
		in.Close()
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
	s, err := m.OpenService(svcName)
	if err != nil {
		s, err = m.CreateService(svcName, dst, mgr.Config{
			StartType:   mgr.StartAutomatic,
			DisplayName: "mcpwin (mcpgw remote management agent)",
			Description: "Guarded remote management for the mcpgw gateway: read-only and read-write SSH keys, backups before changes, audit log.",
		}, "run", "-config", cfgPath)
		if err != nil {
			return fmt.Errorf("create service: %v", err)
		}
		_ = s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 10 * time.Second}, {Type: mgr.ServiceRestart, Delay: time.Minute}}, 86400)
	}
	defer s.Close()
	if err := s.Start(); err != nil {
		return fmt.Errorf("start service: %v (see %s)", err, filepath.Join(dataDir, "start-error.txt"))
	}

	// the firewall admits the gateway only
	_, port, _ := strings.Cut(cfg.Listen[strings.LastIndex(cfg.Listen, ":"):], ":")
	_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+fwRule).Run()
	if err := run("netsh", "advfirewall", "firewall", "add", "rule", "name="+fwRule, "dir=in", "action=allow", "protocol=TCP",
		"localport="+port, "remoteip="+strings.Join(cfg.AllowFrom, ","), "program="+dst); err != nil {
		fmt.Fprintln(os.Stderr, "warning: firewall rule not added:", err)
	}

	fp, line, err := fingerprint(dataDir)
	if err != nil {
		return err
	}
	fmt.Printf("mcpwin %s installed and started.\n  config: %s\n  listen: %s, allowed from: %s\n  host key: %s\n  known_hosts line for the gateway:\n    [<this host>]:%s %s\n",
		version, cfgPath, cfg.Listen, strings.Join(cfg.AllowFrom, ", "), fp, port, line)
	return nil
}

func cmdUninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("cannot reach the service manager (run as administrator): %v", err)
	}
	defer m.Disconnect()
	stopService(m)
	if s, err := m.OpenService(svcName); err == nil {
		err = s.Delete()
		s.Close()
		if err != nil {
			return err
		}
	}
	_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+fwRule).Run()
	fmt.Printf("service removed. Data (config, host key, backups, audit log) is kept in %s\n", defaultDataDir())
	return nil
}
