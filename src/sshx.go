package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	maxOut        = 4 << 20  // raw capture before filtering
	defOutBytes   = 8 << 10  // returned by default
	maxOutBytes   = 64 << 10 // returned at most
	defTimeout    = 60
	maxTimeout    = 600
	maxStdin      = 1 << 20
	minNoteLength = 10
)

// disruptive matches commands that can cut access, stop services or destroy data.
// This is a speed bump that forces an explicit allow_disruptive=true, not a security boundary:
// real privilege separation comes from the read-only credentials on the remote side.
var disruptive = regexp.MustCompile(`(?i)(\b(reboot|shutdown|poweroff|halt|mkfs\S*|wipefs|fdisk|parted|sgdisk|kexec)\b|\binit\s+[06]\b|systemctl\s+(reboot|poweroff|halt|stop|disable|mask|restart)\b|\bpct\s+(stop|shutdown|destroy|restore|reboot|migrate)\b|\bqm\s+(stop|shutdown|destroy|reset|restore|reboot|migrate)\b|\bzpool\s+(destroy|export|offline|detach|remove|labelclear)\b|\bzfs\s+(destroy|rollback)\b|\bdd\s+[^|;&]*of=/dev|rm\s+-[a-z]*r[a-z]*\s+(--\s+)?/(\s|\*|$)|\b(ip6?tables|ebtables)\b[^|;&\n]*\s-[ADIRFXPNZE]\b|\b(ip6?tables|ebtables)-restore\b|\bnft\s+(-f\b|add|delete|destroy|flush|insert|replace|create|reset|rename)\b|\bsysctl\s+(-w\b|-p\b|--system\b|\S+=)|\bip\s+(link|addr|address|route)\s+(set|del|delete|flush|add)|\bdocker\s+(rm|rmi|kill|stop|restart|system\s+prune|volume\s+(rm|prune)|compose\s+(down|rm|stop|restart))|/system\s+(reboot|shutdown|reset-configuration|package|upgrade|routerboard)|/(user|ip|ipv6|interface|routing|ppp|certificate|container|system|tool|queue|snmp)\b[^;\n]*?\s(add|set|remove|disable|enable|move|unset|reset|edit|import|install|uninstall)\b|\bpasswd\b|\bchpasswd\b|authorized_keys|sshd_config|/etc/pve|\bpvecm\b|\bpveum\b)`)

var safePath = regexp.MustCompile(`^[A-Za-z0-9_./@:+,=~ -]{1,512}$`)

type limitedBuf struct {
	buf   bytes.Buffer
	trunc bool
}

func (l *limitedBuf) Write(p []byte) (int, error) {
	room := maxOut - l.buf.Len()
	if room > 0 {
		if len(p) > room {
			l.buf.Write(p[:room])
			l.trunc = true
		} else {
			l.buf.Write(p)
		}
	} else {
		l.trunc = true
	}
	return len(p), nil
}

func (l *limitedBuf) String() string {
	s := strings.ToValidUTF8(l.buf.String(), "?")
	if l.trunc {
		s += "\n[raw output truncated at 4 MiB]"
	}
	return s
}

func (a *App) host(name string) (HostCfg, error) {
	h, ok := a.cfg.Hosts[name]
	if !ok {
		if dh, ok := a.deskHost(name); ok {
			return dh, nil
		}
		names := make([]string, 0, len(a.cfg.Hosts))
		for n := range a.cfg.Hosts {
			names = append(names, n)
		}
		return h, fmt.Errorf("unknown host %q (known: %s)", name, strings.Join(names, ", "))
	}
	return h, nil
}

func (a *App) creds(h HostCfg, write bool) (user, key string, err error) {
	if write {
		if h.RWUser == "" {
			return "", "", errors.New("this host has no write credentials configured (read-only)")
		}
		return h.RWUser, h.RWKey, nil
	}
	return h.ROUser, h.ROKey, nil
}

func (a *App) sshOpts(h HostCfg, key string) []string {
	kh := a.cfg.KnownHosts
	var extra []string
	if h.deskID != 0 {
		kh = a.cfg.Desk.KnownHosts
		extra = a.deskSSHOpts(h)
	}
	return append([]string{
		"-F", "/dev/null",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + kh,
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "IdentitiesOnly=yes",
		"-o", "IdentityAgent=none",
		"-o", "ConnectTimeout=10",
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=3",
		"-i", key,
	}, extra...)
}

func cleanEnv() []string {
	env := []string{"PATH=/usr/bin:/bin", "HOME=/nonexistent", "LANG=C.UTF-8"}
	if runtime.GOOS == "windows" { // development builds: Winsock needs SystemRoot
		env = append(env, "SYSTEMROOT="+os.Getenv("SYSTEMROOT"))
	}
	return env
}

// lockHost serialises writes to a host; a caller that has gone away stops waiting and never runs its command.
func (a *App) lockHost(ctx context.Context, name string) (func(), error) {
	v, _ := a.hostLocks.LoadOrStore(name, make(chan struct{}, 1))
	c := v.(chan struct{})
	select {
	case c <- struct{}{}:
		return func() { <-c }, nil
	case <-ctx.Done():
		return nil, errors.New("not run: another write to this host is still going on")
	}
}

type execArgs struct {
	Host           string   `json:"host"`
	Hosts          []string `json:"hosts"`  // several hosts: aliases, "@group", "*" (read mode only)
	Window         string   `json:"window"` // id of an open change window (supplies reason/backup_note)
	Command        string   `json:"command"`
	Mode           string   `json:"mode"` // "read" (default) or "write"
	TimeoutSec     int      `json:"timeout_sec"`
	Stdin          string   `json:"stdin"`
	Reason         string   `json:"reason"`
	BackupNote     string   `json:"backup_note"`
	AllowDisruptiv bool     `json:"allow_disruptive"`
	Grep           string   `json:"grep"`       // keep only stdout lines matching this regexp
	Head           int      `json:"head"`       // keep the first N lines (after grep)
	Tail           int      `json:"tail"`       // keep the last N lines (after grep)
	MaxBytes       int      `json:"max_bytes"`  // cap of returned stdout, default 8 KiB, max 64 KiB
	Commands       []string `json:"commands"`   // batch: run these one after another (instead of command)
	Background     bool     `json:"background"` // start as a job and return its id at once (poll with op=job)
	LogNode        string   `json:"log_node"`   // write mode: append a kb log entry to this node afterwards
}

// shapeOutput applies grep/head/tail and the byte cap on the gateway side, so large outputs cost few tokens.
func shapeOutput(s string, x execArgs) (string, error) {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	total := len(lines)
	if s == "" {
		lines, total = nil, 0
	}
	if x.Grep != "" {
		re, err := regexp.Compile(x.Grep)
		if err != nil {
			return "", fmt.Errorf("grep: %v", err)
		}
		kept := lines[:0:0]
		for _, l := range lines {
			if re.MatchString(l) {
				kept = append(kept, l)
			}
		}
		lines = kept
	}
	if x.Head > 0 && len(lines) > x.Head {
		lines = lines[:x.Head]
	}
	if x.Tail > 0 && len(lines) > x.Tail {
		lines = lines[len(lines)-x.Tail:]
	}
	out := strings.Join(lines, "\n")
	limit := x.MaxBytes
	if limit <= 0 {
		limit = defOutBytes
	}
	if limit > maxOutBytes {
		limit = maxOutBytes
	}
	if len(out) > limit {
		full := len(out)
		switch {
		case x.Tail > 0: // the caller asked for the end: start at a line boundary
			t := out[full-limit:]
			if i := strings.IndexByte(t, '\n'); i >= 0 && i < len(t)-1 {
				t = t[i+1:]
			}
			out = strings.ToValidUTF8(t, "")
		case x.Head > 0: // the caller asked for the start
			out = strings.ToValidUTF8(out[:limit], "")
		default: // keep the start and the end, the middle is usually the least useful
			h := limit * 2 / 3
			t := out[full-(limit-h):]
			if i := strings.IndexByte(t, '\n'); i >= 0 && i < len(t)-1 {
				t = t[i+1:]
			}
			skipped := full - h - len(t)
			out = strings.ToValidUTF8(out[:h], "") + fmt.Sprintf("\n[… %d bytes (%d lines) skipped …]\n", skipped, strings.Count(out[h:full-len(t)], "\n")) + strings.ToValidUTF8(t, "")
		}
		out += fmt.Sprintf("\n[cut to %d of %d bytes; %d lines total — narrow with grep/head/tail or raise max_bytes]", limit, full, total)
	} else if len(lines) < total {
		out += fmt.Sprintf("\n[%d of %d lines shown]", len(lines), total)
	}
	return out, nil
}

// checkWrite enforces the guard-rails for state-changing operations.
func checkWrite(reason, backup string) error {
	if len(strings.TrimSpace(reason)) < minNoteLength || len(strings.TrimSpace(backup)) < minNoteLength {
		return errors.New("write mode requires 'reason' and 'backup_note' (what backup/rollback exists), at least 10 characters each")
	}
	return nil
}

// winAgentEnv builds the ssh SetEnv option for a host that runs the mcpwin agent. The agent makes its own
// disruptive check (it parses the PowerShell text), so it has to be told that allow_disruptive was given;
// reason and backup note go into its audit log. Values are base64url: no spaces or quotes on the option line.
func winAgentEnv(x execArgs) string {
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(clip(s, 300))) }
	env := "SetEnv=MCPGW_REASON=" + enc(x.Reason) + " MCPGW_BACKUP=" + enc(x.BackupNote)
	if x.AllowDisruptiv {
		env += " MCPGW_DISRUPTIVE=1"
	}
	return env
}

// sshExec is the tool entry point: background jobs, batches and the optional kb log entry.
func (a *App) sshExec(ctx context.Context, x execArgs) (string, error) {
	if x.Window != "" {
		if x.Mode != "write" {
			return "", errors.New("window is for mode=write")
		}
		entries := x.Hosts
		if x.Host != "" {
			entries = []string{x.Host}
		}
		if err := a.windowFill(x.Window, entries, &x.Reason, &x.BackupNote); err != nil {
			return "", err
		}
	}
	if len(x.Hosts) > 0 {
		return a.sshMulti(ctx, x)
	}
	if x.LogNode != "" && x.Mode != "write" {
		return "", errors.New("log_node is for mode=write")
	}
	if x.Mode == "write" && x.LogNode == "" {
		if h, herr := a.host(x.Host); herr == nil {
			x.LogNode = h.LogNode // per-host default from the config
		}
	}
	if x.Background {
		if _, err := a.host(x.Host); err != nil {
			return "", err
		}
		if err := a.precheck(x); err != nil {
			return "", err
		}
		j, err := jobs.start(a, x)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("job %s started on %s; poll with ssh op=job id=%s", j.ID, x.Host, j.ID), nil
	}
	return a.sshRun(ctx, x)
}

// precheck validates a request before anything runs (all commands of a batch are checked up front).
func (a *App) precheck(x execArgs) error {
	cmds := x.Commands
	if len(cmds) == 0 {
		cmds = []string{x.Command}
	} else if strings.TrimSpace(x.Command) != "" {
		return errors.New("use either command or commands, not both")
	}
	if len(cmds) > 20 {
		return errors.New("at most 20 commands per batch")
	}
	for _, c := range cmds {
		if strings.TrimSpace(c) == "" || len(c) > 8192 || strings.ContainsRune(c, 0) {
			return errors.New("command empty, too long or contains NUL")
		}
		if x.Mode == "write" && disruptive.MatchString(c+"\n"+x.Stdin) && !x.AllowDisruptiv {
			return fmt.Errorf("command looks disruptive (service/network/user/firewall/storage change): %q; repeat with allow_disruptive=true only if the backup and rollback plan are in place", clip(c, 120))
		}
		if x.Mode != "write" {
			if _, _, err := readPipeline(c); err != nil {
				return err
			}
		}
	}
	if x.Mode == "write" {
		return checkWrite(x.Reason, x.BackupNote)
	}
	return nil
}

// sshRun runs one command or a batch and appends the kb log entry when asked.
func (a *App) sshRun(ctx context.Context, x execArgs) (string, error) {
	if err := a.precheck(x); err != nil {
		return "", err
	}
	var res string
	var err error
	codes := []string{}
	if len(x.Commands) == 0 {
		res, err = a.sshExecOne(ctx, x)
		if err == nil {
			codes = append(codes, strings.TrimPrefix(strings.SplitN(res, "\n", 2)[0], "exit "))
		}
	} else {
		var sb strings.Builder
		per := x
		per.Commands = nil
		if x.MaxBytes <= 0 {
			per.MaxBytes = defOutBytes / 2
		}
		for i, c := range x.Commands {
			per.Command = c
			r, e := a.sshExecOne(ctx, per)
			fmt.Fprintf(&sb, "### [%d] %s\n", i+1, clip(c, 160))
			if e != nil {
				fmt.Fprintf(&sb, "error: %v\n", e)
				codes = append(codes, "err")
				continue
			}
			sb.WriteString(r)
			sb.WriteString("\n")
			codes = append(codes, strings.TrimPrefix(strings.SplitN(r, "\n", 2)[0], "exit "))
		}
		res = strings.TrimRight(sb.String(), "\n")
		if len(res) > maxOutBytes {
			res = strings.ToValidUTF8(res[:maxOutBytes], "") + "\n[batch output cut at 64 KiB]"
		}
	}
	if x.LogNode != "" {
		cmd := x.Command
		if len(x.Commands) > 0 {
			cmd = strings.Join(x.Commands, " ;; ")
		}
		status := "exit " + strings.Join(codes, ",")
		if err != nil {
			status = "error: " + err.Error()
		}
		entry := fmt.Sprintf("ssh %s (write, %s): %s. Backup/rollback: %s. Command: %s", x.Host, status, x.Reason, x.BackupNote, clip(maskSecrets(cmd), 400))
		if msg, lerr := a.fsys.kbLog(x.LogNode, entry); lerr != nil {
			res += "\n[kb log failed: " + lerr.Error() + "]"
		} else {
			res += "\n[" + msg + "]"
		}
	}
	return res, err
}

func (a *App) sshExecOne(ctx context.Context, x execArgs) (string, error) {
	h, err := a.host(x.Host)
	if err != nil {
		return "", err
	}
	write := x.Mode == "write"
	if x.Mode != "" && x.Mode != "read" && x.Mode != "write" {
		return "", errors.New(`mode must be "read" or "write"`)
	}
	if strings.TrimSpace(x.Command) == "" || len(x.Command) > 8192 || strings.ContainsRune(x.Command, 0) {
		return "", errors.New("command empty, too long or contains NUL")
	}
	if len(x.Stdin) > maxStdin {
		return "", errors.New("stdin too large")
	}
	if x.Grep != "" {
		if _, err := regexp.Compile(x.Grep); err != nil {
			return "", fmt.Errorf("grep: %v", err)
		}
	}
	if write {
		if err := checkWrite(x.Reason, x.BackupNote); err != nil {
			return "", err
		}
		if disruptive.MatchString(x.Command+"\n"+x.Stdin) && !x.AllowDisruptiv {
			return "", errors.New("command looks disruptive (service/network/user/firewall/storage change); repeat with allow_disruptive=true only if the backup and rollback plan are in place")
		}
		unlock, err := a.lockHost(ctx, x.Host)
		if err != nil {
			return "", err
		}
		defer unlock()
	}
	var filters []lineFilter
	remoteCmd := x.Command
	if !write {
		if remoteCmd, filters, err = readPipeline(x.Command); err != nil {
			return "", err
		}
	}
	user, key, err := a.creds(h, write)
	if err != nil {
		return "", err
	}
	to := x.TimeoutSec
	if to <= 0 {
		to = defTimeout
	}
	if to > maxTimeout {
		to = maxTimeout
	}
	cctx, cancel := context.WithTimeout(ctx, time.Duration(to)*time.Second)
	defer cancel()
	args := a.sshOpts(h, key)
	if h.OS == "windows" && write {
		args = append(args, "-o", winAgentEnv(x))
	}
	args = append(args, "-p", strconv.Itoa(h.Port), user+"@"+h.Addr, "--", remoteCmd)
	cmd := exec.CommandContext(cctx, a.cfg.SSHBin, args...)
	cmd.Env = cleanEnv()
	var so, se limitedBuf
	cmd.Stdout, cmd.Stderr = &so, &se
	if x.Stdin != "" {
		cmd.Stdin = strings.NewReader(x.Stdin)
	}
	runErr := cmd.Run()
	code := 0
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			code = ee.ExitCode()
		} else {
			code = -1
		}
	}
	if cctx.Err() == context.DeadlineExceeded {
		se.Write([]byte("\n[timeout after " + strconv.Itoa(to) + "s]"))
	}
	raw, err := applyFilters(so.String(), filters)
	if err != nil {
		return "", err
	}
	stdout, err := shapeOutput(maskSecrets(raw), x)
	if err != nil {
		return "", err
	}
	res := fmt.Sprintf("exit %d\n%s", code, stdout)
	if e := strings.TrimSpace(maskSecrets(se.String())); e != "" {
		if len(e) > 4096 {
			e = strings.ToValidUTF8(e[len(e)-4096:], "") // the end of stderr carries the error
		}
		res += "\n--- stderr ---\n" + e
	}
	return res, nil
}

type xferArgs struct {
	Host       string   `json:"host"`
	Hosts      []string `json:"hosts"`
	Window     string   `json:"window"`
	RemotePath string   `json:"remote_path"`
	TmpPath    string   `json:"tmp_path"`
	Reason     string   `json:"reason"`
	BackupNote string   `json:"backup_note"`
}

func (a *App) scp(ctx context.Context, x xferArgs, upload bool) (string, error) {
	if x.Window != "" {
		if !upload {
			return "", errors.New("window is for uploads")
		}
		entries := x.Hosts
		if x.Host != "" {
			entries = []string{x.Host}
		}
		if err := a.windowFill(x.Window, entries, &x.Reason, &x.BackupNote); err != nil {
			return "", err
		}
	}
	if len(x.Hosts) > 0 {
		if !upload {
			return "", errors.New("download takes a single host")
		}
		return a.scpMulti(ctx, x)
	}
	h, err := a.host(x.Host)
	if err != nil {
		return "", err
	}
	if !safePath.MatchString(x.RemotePath) || strings.HasPrefix(x.RemotePath, "-") || strings.Contains(x.RemotePath, "..") {
		return "", errors.New("remote_path contains unsupported characters")
	}
	local, err := a.fsys.tmpLocalPath(x.TmpPath)
	if err != nil {
		return "", err
	}
	if upload {
		if err := checkWrite(x.Reason, x.BackupNote); err != nil {
			return "", err
		}
		if _, err := os.Stat(local); err != nil {
			return "", errors.New("tmp_path does not exist (write the file to the tmp root first)")
		}
		unlock, err := a.lockHost(ctx, x.Host)
		if err != nil {
			return "", err
		}
		defer unlock()
	} else {
		rel, _ := cleanRel(x.TmpPath)
		r, _ := a.fsys.root("tmp")
		if err := mkdirAll(r, path.Dir(rel)); err != nil {
			return "", err
		}
	}
	user, key, err := a.creds(h, upload)
	if err != nil {
		return "", err
	}
	args := a.sshOpts(h, key)
	args = append(args, "-q", "-P", strconv.Itoa(h.Port))
	if h.SCPLegacy {
		args = append(args, "-O")
	}
	remote := user + "@" + h.Addr + ":" + x.RemotePath
	if upload {
		args = append(args, "--", local, remote)
	} else {
		args = append(args, "--", remote, local)
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(cctx, a.cfg.SCPBin, args...)
	cmd.Env = cleanEnv()
	var se limitedBuf
	cmd.Stderr = &se
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("scp failed: %v: %s", err, se.String())
	}
	if upload {
		return fmt.Sprintf("uploaded tmp:%s -> %s:%s", x.TmpPath, x.Host, x.RemotePath), nil
	}
	st, _ := os.Stat(local)
	size := int64(0)
	if st != nil {
		size = st.Size()
	}
	return fmt.Sprintf("downloaded %s:%s -> tmp:%s (%d bytes)", x.Host, x.RemotePath, x.TmpPath, size), nil
}
