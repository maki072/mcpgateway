package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type Server struct {
	cfg       *Config
	audit     *Audit
	an        *Analyzer
	sshCfg    *ssh.ServerConfig
	exeDir    string
	winDir    string
	exePath   string
	desk      *Desk  // set when running as mcpdesk (remote help over the gateway link)
	workDir   string // command scripts and the analyzer (agent-only)
	scratch   string // working directory of commands
	protected []string
	started   time.Time
	sem       chan struct{}
	rwMu      sync.Mutex // write commands run one at a time

	failMu sync.Mutex
	fails  []time.Time
}

func newServer(cfg *Config) (*Server, error) {
	exe, _ := os.Executable()
	s := &Server{cfg: cfg, exeDir: filepath.Dir(exe), exePath: exe, winDir: os.Getenv("SystemRoot"), started: time.Now(),
		sem: make(chan struct{}, cfg.MaxSessions)}
	s.workDir = filepath.Join(cfg.DataDir, "work")
	s.scratch = filepath.Join(cfg.DataDir, "scratch")
	for _, d := range []string{s.workDir, s.scratch, s.backupRoot()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	sd := os.Getenv("SystemDrive")
	s.protected = append([]string{s.winDir, filepath.Join(s.winDir, "System32"), os.Getenv("ProgramFiles"),
		os.Getenv("ProgramFiles(x86)"), os.Getenv("ProgramData"), sd + `\Users`, sd + `\System Volume Information`}, cfg.ProtectedPaths...)
	s.audit = &Audit{path: filepath.Join(cfg.DataDir, "audit.log")}
	var err error
	if s.an, err = newAnalyzer(cfg.PowerShell, s.workDir); err != nil {
		return nil, err
	}
	signer, err := loadHostKey(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("host key: %w", err)
	}
	s.sshCfg = &ssh.ServerConfig{
		MaxAuthTries:  3,
		ServerVersion: "SSH-2.0-mcpwin_" + version,
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			k := string(key.Marshal())
			role := ""
			if _, ok := cfg.ro[k]; ok {
				role = "ro"
			} else if _, ok := cfg.rw[k]; ok {
				role = "rw"
			}
			if role == "" {
				return nil, errors.New("unknown key")
			}
			return &ssh.Permissions{Extensions: map[string]string{"role": role, "fp": ssh.FingerprintSHA256(key)}}, nil
		},
	}
	s.sshCfg.AddHostKey(signer)
	return s, nil
}

// tooManyFailures: after 10 failed logins in 10 minutes new connections are refused until the window passes.
func (s *Server) tooManyFailures(add bool) bool {
	s.failMu.Lock()
	defer s.failMu.Unlock()
	cut := time.Now().Add(-10 * time.Minute)
	keep := s.fails[:0]
	for _, t := range s.fails {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	s.fails = keep
	if add {
		s.fails = append(s.fails, time.Now())
	}
	return len(s.fails) >= 10
}

func (s *Server) serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	s.audit.log(map[string]any{"ev": "start", "version": version, "listen": s.cfg.Listen})
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			s.pruneBackups()
			select {
			case <-ctx.Done():
				return
			case <-time.After(12 * time.Hour):
			}
		}
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				s.an.Close()
				s.audit.log(map[string]any{"ev": "stop"})
				return nil
			}
			time.Sleep(200 * time.Millisecond)
			continue
		}
		host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		if !s.cfg.allowed(net.ParseIP(host)) {
			s.audit.log(map[string]any{"ev": "refused", "remote": host, "why": "address not in allow_from"})
			_ = c.Close()
			continue
		}
		if s.tooManyFailures(false) {
			_ = c.Close()
			continue
		}
		go s.handleConn(ctx, c, host)
	}
}

func (s *Server) handleConn(ctx context.Context, nc net.Conn, remote string) {
	defer nc.Close()
	if s.desk != nil {
		s.desk.connDelta(+1)
		defer s.desk.connDelta(-1)
	}
	_ = nc.SetDeadline(time.Now().Add(20 * time.Second))
	sc, chans, reqs, err := ssh.NewServerConn(nc, s.sshCfg)
	if err != nil {
		s.tooManyFailures(true)
		s.audit.log(map[string]any{"ev": "auth_fail", "remote": remote, "err": clip(err.Error(), 200)})
		return
	}
	_ = nc.SetDeadline(time.Time{})
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		_ = sc.Wait()
		cancel() // the gateway went away: stop whatever it started
	}()
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		if nch.ChannelType() != "session" {
			_ = nch.Reject(ssh.Prohibited, "only exec sessions are served")
			continue
		}
		ch, creqs, err := nch.Accept()
		if err != nil {
			continue
		}
		go s.session(ctx, &sess{role: sc.Permissions.Extensions["role"], fp: sc.Permissions.Extensions["fp"], remote: remote, env: map[string]string{}}, ch, creqs)
	}
}

type sess struct {
	role, fp, remote string
	env              map[string]string
}

func (x *sess) envText(k string) string {
	b, err := base64.RawURLEncoding.DecodeString(x.env[k])
	if err != nil {
		return ""
	}
	return string(b)
}

func (s *Server) session(ctx context.Context, x *sess, ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for req := range reqs {
		switch req.Type {
		case "env":
			var kv struct{ K, V string }
			ok := ssh.Unmarshal(req.Payload, &kv) == nil && strings.HasPrefix(kv.K, "MCPGW_") && len(kv.V) <= 4096 && len(x.env) < 8
			if ok {
				x.env[kv.K] = kv.V
			}
			_ = req.Reply(ok, nil)
		case "exec":
			var p struct{ Cmd string }
			if ssh.Unmarshal(req.Payload, &p) != nil {
				_ = req.Reply(false, nil)
				return
			}
			_ = req.Reply(true, nil)
			go func() {
				for r := range reqs {
					_ = r.Reply(false, nil)
				}
			}()
			code := s.exec(ctx, x, p.Cmd, ch)
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ C uint32 }{uint32(code)}))
			return
		default: // no shell, no pty, no subsystems, no forwarding
			_ = req.Reply(false, nil)
		}
	}
}

func (s *Server) exec(ctx context.Context, x *sess, line string, ch ssh.Channel) (code int) {
	start := time.Now()
	ev := map[string]any{"ev": "exec", "role": x.role, "remote": x.remote, "key": x.fp, "cmd": line}
	if r := x.envText("MCPGW_REASON"); r != "" {
		ev["reason"] = r
	}
	if b := x.envText("MCPGW_BACKUP"); b != "" {
		ev["backup_note"] = b
	}
	defer func() {
		ev["exit"] = code
		ev["ms"] = time.Since(start).Milliseconds()
		s.audit.log(ev)
	}()
	deny := func(format string, a ...any) int {
		msg := fmt.Sprintf(format, a...)
		ev["denied"] = clip(msg, 500)
		fmt.Fprintln(ch.Stderr(), "mcpwin: "+msg)
		return 126
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		return deny("too many sessions")
	}
	line = strings.TrimSpace(line)
	if line == "" || len(line) > 16384 || strings.ContainsRune(line, 0) {
		return deny("empty or oversized command")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(s.cfg.MaxRuntimeSec)*time.Second)
	defer cancel()
	disruptiveOK := x.env["MCPGW_DISRUPTIVE"] == "1"

	if line == "scp" || strings.HasPrefix(line, "scp ") {
		mode, path, err := parseSCP(line)
		if err != nil {
			return deny("%v", err)
		}
		if mode == 't' {
			if x.role != "rw" {
				return deny("denied (read mode): uploads need the write key")
			}
			s.rwMu.Lock()
			defer s.rwMu.Unlock()
			id, err := s.scpSink(ch, path, line)
			if id != "" {
				ev["backup"] = id
			}
			if err != nil {
				fmt.Fprintf(ch, "\x01mcpwin: %v\n", err)
				ev["err"] = err.Error()
				return 1
			}
			return 0
		}
		if err := s.scpSource(ch, path); err != nil {
			fmt.Fprintf(ch, "\x01mcpwin: %v\n", err)
			ev["err"] = err.Error()
			return 1
		}
		return 0
	}
	if line == "mcpwin" || strings.HasPrefix(line, "mcpwin ") {
		return s.builtin(ctx, x, line, ch, ev, deny, disruptiveOK)
	}

	an, err := s.an.Analyze(line)
	if err != nil {
		return deny("cannot check the command (%v); nothing was run", err)
	}
	if x.role != "rw" {
		if strings.Contains(strings.ToLower(line), "host_ed25519") {
			return deny("denied: the agent's host key is off limits")
		}
		if err := checkRO(an, s.cfg.extra); err != nil {
			return deny("denied (read mode): %v", err)
		}
		c, err := s.runPS(ctx, line, true, ch, ch.Stderr())
		if err != nil {
			fmt.Fprintln(ch.Stderr(), "mcpwin: "+err.Error())
			ev["err"] = err.Error()
		}
		return c
	}

	v := classifyRW(line, an, s.selfDirs())
	pl := s.planTargets(v.Targets)
	for _, w := range pl.why {
		v.raise(pl.level, "%s", w)
	}
	ev["level"] = levelName(v.Level)
	switch {
	case v.Level == lvForbidden:
		return deny("forbidden: %s", strings.Join(v.Why, "; "))
	case v.Level == lvDisruptive && !disruptiveOK:
		return deny("disruptive: %s. Nothing was run. Repeat with allow_disruptive=true once the backup and the rollback are ready", strings.Join(v.Why, "; "))
	}
	s.rwMu.Lock()
	defer s.rwMu.Unlock()
	if v.Level == lvDisruptive && s.desk != nil {
		if note := s.desk.restorePointOnce(ctx); note != "" {
			fmt.Fprintf(ch.Stderr(), "[mcpwin: %s]\n", note)
			ev["restore_point"] = note
		}
	}
	id, err := s.backup(pl.items, line)
	if err != nil {
		return deny("%v; nothing was run", err)
	}
	c, err := s.runPS(ctx, line, false, ch, ch.Stderr())
	if err != nil {
		fmt.Fprintln(ch.Stderr(), "mcpwin: "+err.Error())
		ev["err"] = err.Error()
	}
	if id != "" {
		ev["backup"] = id
		fmt.Fprintf(ch.Stderr(), "[mcpwin: previous content of %d item(s) saved as backup %s; undo: mcpwin restore %s]\n", len(pl.items), id, id)
	}
	for _, n := range pl.notes {
		fmt.Fprintf(ch.Stderr(), "[mcpwin: %s]\n", n)
	}
	return c
}

const helpText = `mcpwin ` + version + ` - guarded remote management of this Windows host.
Any other command line is PowerShell.
  read key : inspection only (Get-*, filters, a fixed list of native tools); everything else is refused.
  write key: administrator. Disruptive commands need allow_disruptive=true; a few are never run.
             Files that a command deletes or overwrites are copied to the backup store first.
Built-in commands:
  mcpwin info                 version, host, limits
  mcpwin check <command>      show how a command would be judged, without running it
  mcpwin backups [n]          list backups
  mcpwin audit [n]            last audit lines
  mcpwin write <path>         (write) replace a file with stdin, keeping a backup
  mcpwin append <path>        (write) append stdin to a file, keeping a backup
  mcpwin restore <id>         (write) put the files of a backup back
  mcpwin reboot [seconds]     (write, disruptive) restart after a delay; 'mcpwin abort' cancels
  mcpwin poweroff [seconds]   (write, disruptive) shut down after a delay
  mcpwin abort                (write) cancel a pending reboot or shutdown
`

func (s *Server) builtin(ctx context.Context, x *sess, line string, ch ssh.Channel, ev map[string]any, deny func(string, ...any) int, disruptiveOK bool) int {
	f := strings.Fields(line)
	sub, rest := "help", ""
	if len(f) > 1 {
		sub = f[1]
		rest = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(line, "mcpwin")), sub))
	}
	num := func(def, max int) int {
		n, err := strconv.Atoi(rest)
		if err != nil || n <= 0 {
			return def
		}
		if n > max {
			return max
		}
		return n
	}
	if s.desk != nil {
		if code, ok := s.desk.builtin(ctx, x, sub, rest, ch, ev, deny, disruptiveOK); ok {
			return code
		}
	}
	switch sub {
	case "help":
		io.WriteString(ch, helpText)
		if s.desk != nil {
			io.WriteString(ch, deskHelpText)
		}
		return 0
	case "info":
		host, _ := os.Hostname()
		fmt.Fprintf(ch, "mcpwin %s on %s, up %s\nrole of this key: %s\ndata: %s\nmax runtime: %ds; backups kept %d days (files up to %d MiB, trees up to %d files / %d MiB)\n",
			version, host, time.Since(s.started).Round(time.Second), x.role, s.cfg.DataDir, s.cfg.MaxRuntimeSec,
			s.cfg.BackupKeepDays, s.cfg.BackupMaxFileMB, s.cfg.BackupMaxTreeFiles, s.cfg.BackupMaxTreeMB)
		return 0
	case "backups":
		io.WriteString(ch, s.listBackups(num(20, 200)))
		return 0
	case "audit":
		io.WriteString(ch, s.audit.tail(num(30, 500)))
		return 0
	case "check":
		out, err := s.check(rest)
		if err != nil {
			return deny("%v", err)
		}
		io.WriteString(ch, out)
		return 0
	}
	if x.role != "rw" {
		return deny("denied (read mode): 'mcpwin %s' needs the write key", sub)
	}
	s.rwMu.Lock()
	defer s.rwMu.Unlock()
	switch sub {
	case "write", "append":
		if rest == "" {
			return deny("usage: mcpwin %s <path> (content on stdin)", sub)
		}
		target := normPath(rest, s.scratch)
		pl := s.planTargets([]Target{{Path: target, Op: "overwrite", Literal: true}})
		if pl.level == lvForbidden {
			return deny("forbidden: %s", strings.Join(pl.why, "; "))
		}
		data, err := io.ReadAll(io.LimitReader(ch, 64<<20+1))
		if err != nil || len(data) > 64<<20 {
			return deny("stdin unreadable or larger than 64 MiB")
		}
		id, err := s.backup(pl.items, line)
		if err != nil {
			return deny("%v; nothing was written", err)
		}
		if sub == "write" {
			tmp := target + ".mcpwin-" + randHex(4)
			if err = os.WriteFile(tmp, data, 0o644); err == nil {
				if err = os.Rename(tmp, target); err != nil {
					os.Remove(tmp)
				}
			}
		} else {
			var fh *os.File
			if fh, err = os.OpenFile(target, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
				_, err = fh.Write(data)
				if cerr := fh.Close(); err == nil {
					err = cerr
				}
			}
		}
		if err != nil {
			fmt.Fprintln(ch.Stderr(), "mcpwin: "+err.Error())
			return 1
		}
		fmt.Fprintf(ch, "%s: %d bytes -> %s\n", sub, len(data), target)
		if id != "" {
			ev["backup"] = id
			fmt.Fprintf(ch, "previous content saved as backup %s; undo: mcpwin restore %s\n", id, id)
		}
		return 0
	case "restore":
		out, err := s.restore(rest)
		io.WriteString(ch, out)
		if err != nil {
			fmt.Fprintln(ch.Stderr(), "mcpwin: "+err.Error())
			return 1
		}
		return 0
	case "reboot", "poweroff":
		if !disruptiveOK {
			return deny("disruptive: %s. Nothing was run. Repeat with allow_disruptive=true once the backup and the rollback are ready", sub)
		}
		delay := num(60, 3600)
		if delay < s.cfg.MinShutdownDelay {
			delay = s.cfg.MinShutdownDelay
		}
		flag := "/r"
		if sub == "poweroff" {
			flag = "/s"
		}
		note := "mcpwin: " + clip(x.envText("MCPGW_REASON"), 200)
		out, err := exec.CommandContext(ctx, filepath.Join(s.winDir, "System32", "shutdown.exe"), flag, "/t", strconv.Itoa(delay), "/c", note).CombinedOutput()
		ch.Write(out)
		if err != nil {
			return 1
		}
		fmt.Fprintf(ch, "%s scheduled in %d s; cancel with: mcpwin abort\n", sub, delay)
		return 0
	case "abort":
		out, err := exec.CommandContext(ctx, filepath.Join(s.winDir, "System32", "shutdown.exe"), "/a").CombinedOutput()
		ch.Write(out)
		if err != nil {
			return 1
		}
		io.WriteString(ch, "pending shutdown cancelled\n")
		return 0
	}
	return deny("unknown built-in %q; see 'mcpwin help'", sub)
}

// check explains how a command would be judged in both modes, without running it.
func (s *Server) check(src string) (string, error) {
	if strings.TrimSpace(src) == "" {
		return "", errors.New("usage: mcpwin check <command>")
	}
	an, err := s.an.Analyze(src)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	if err := checkRO(an, s.cfg.extra); err != nil {
		fmt.Fprintf(&sb, "read : denied - %v\n", err)
	} else {
		sb.WriteString("read : allowed\n")
	}
	v := classifyRW(src, an, s.selfDirs())
	pl := s.planTargets(v.Targets)
	for _, w := range pl.why {
		v.raise(pl.level, "%s", w)
	}
	fmt.Fprintf(&sb, "write: %s", levelName(v.Level))
	if len(v.Why) > 0 {
		fmt.Fprintf(&sb, " - %s", strings.Join(v.Why, "; "))
	}
	sb.WriteString("\n")
	for _, it := range pl.items {
		fmt.Fprintf(&sb, "would back up: %s\n", it)
	}
	for _, n := range pl.notes {
		fmt.Fprintf(&sb, "note: %s\n", n)
	}
	return sb.String(), nil
}
