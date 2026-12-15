package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

const deskHelpText = `mcpdesk (remote help over the gateway link) adds:
  mcpwin status               link, rights, sessions, power, proxy
  mcpwin diag                 network diagnostics (DNS, router, internet, gateway)
  mcpwin sysinfo              hardware and system summary
  mcpwin screens              displays and their coordinates
  mcpwin sessions             Windows sessions (console, RDP) and the one in use
  mcpwin session <id|0>       (write) work in that session; 0: automatic (service only)
  mcpwin screenshot [display] [maxwidth] [quality]   JPEG (with a length-prefixed JSON header) on stdout
  mcpwin message <text>       (write) show a message on the user's screen
  mcpwin ask [seconds] <text> (write) Yes/No question on the user's screen; prints yes, no or timeout
  mcpwin input                (write) JSON actions on stdin: move click drag scroll type key wait
  mcpwin clipboard get        read the user's clipboard
  mcpwin clipboard set        (write) stdin becomes the clipboard text
  mcpwin elevate              (write) ask the user for administrator rights (UAC); the agent restarts elevated
  mcpwin restorepoint [text]  (write) system restore point, only before risky changes; skipped when the last one is < 24 h old (never automatic)
  mcpwin selfupdate <file>    (write) replace the agent with an uploaded build for the same gateway, restart
  mcpwin service install      (write, disruptive) keep access without the window (Windows service, starts with Windows)
  mcpwin service uninstall    (write, disruptive) remove the service
`

// builtin handles the desk-only built-ins; ok=false passes the call to the common ones.
func (d *Desk) builtin(ctx context.Context, x *sess, sub, rest string, ch ssh.Channel, ev map[string]any, deny func(string, ...any) int, disruptiveOK bool) (int, bool) {
	rw := x.role == "rw"
	needRW := func() bool { return !rw }
	fail := func(err error) int {
		fmt.Fprintln(ch.Stderr(), "mcpwin: "+err.Error())
		ev["err"] = err.Error()
		return 1
	}
	switch sub {
	case "status":
		st, _ := d.snapshot()
		host, _ := os.Hostname()
		mode := "window (attended)"
		if d.service {
			mode = "Windows service"
		}
		fmt.Fprintf(ch, "mcp016desk %s on %s, id %05d, mode %s\nuser at the PC: %s\nadministrator rights: %v\nsessions: %d, paused: %v\npower: %s\nproxy: %s\nOS: %s\nrestore point: %s\n",
			version, host, st.ID, mode, consoleUser(d.service), st.Elevated, st.Sessions, st.Paused, st.Awake, st.Proxy, osVersion(), st.Restore)
		return 0, true
	case "diag":
		r := d.runDiag(ctx)
		io.WriteString(ch, r.text())
		return 0, true
	case "sysinfo":
		var errb strings.Builder
		code, err := d.srv.runPS(ctx, sysinfoPS, true, ch, &errb)
		if err != nil {
			return fail(err), true
		}
		// fixed script; restore points are readable only with the agent's own (admin) token
		d.srv.runPS(ctx, lastRestorePointPS, false, ch, &errb)
		return code, true
	case "screens":
		b, err := d.ui("screens", nil, nil)
		if err != nil {
			return fail(err), true
		}
		ch.Write(b)
		return 0, true
	case "sessions":
		sid, err := d.userSession()
		if err != nil {
			fmt.Fprintln(ch, err.Error())
		}
		list := listSessions()
		if !d.service {
			io.WriteString(ch, "window mode: only the session the program runs in; install the service to choose\n")
		}
		io.WriteString(ch, sessionsText(list, sid, d.sessWant.Load()))
		return 0, true
	case "screenshot":
		b, err := d.ui("screenshot", strings.Fields(rest), nil)
		if err != nil {
			return fail(err), true
		}
		d.addLog("read", "снимок экрана")
		ch.Write(b)
		return 0, true
	case "clipboard":
		switch strings.TrimSpace(rest) {
		case "get":
			b, err := d.ui("clipget", nil, nil)
			if err != nil {
				return fail(err), true
			}
			d.addLog("read", "чтение буфера обмена")
			ch.Write(b)
			return 0, true
		case "set":
			if needRW() {
				return deny("denied (read mode): clipboard set needs the write key"), true
			}
			data, err := io.ReadAll(io.LimitReader(ch, 1<<20))
			if err != nil {
				return fail(err), true
			}
			if _, err := d.ui("clipset", nil, data); err != nil {
				return fail(err), true
			}
			d.addLog("write", "запись в буфер обмена")
			fmt.Fprintf(ch, "clipboard set (%d bytes)\n", len(data))
			return 0, true
		}
		return deny("usage: mcpwin clipboard get|set"), true
	}
	if !rw {
		switch sub {
		case "session", "message", "ask", "input", "elevate", "restorepoint", "selfupdate", "service":
			return deny("denied (read mode): 'mcpwin %s' needs the write key", sub), true
		}
		return 0, false
	}
	switch sub {
	case "session":
		n, err := strconv.ParseUint(strings.TrimSpace(rest), 10, 32)
		if err != nil {
			return deny("usage: mcpwin session <id|0>"), true
		}
		if !d.service {
			return deny("choosing a session needs the service (mcpwin service install)"), true
		}
		if n != 0 {
			if _, err := d.sessionFor(uint32(n)); err != nil {
				return fail(err), true
			}
		}
		d.sessWant.Store(uint32(n))
		d.addLog("write", "оператор выбрал сеанс Windows: "+strconv.FormatUint(n, 10))
		sid, _ := d.userSession()
		io.WriteString(ch, sessionsText(listSessions(), sid, uint32(n)))
		return 0, true
	case "message":
		if strings.TrimSpace(rest) == "" {
			return deny("usage: mcpwin message <text>"), true
		}
		d.addLog("msg", rest)
		if _, err := d.sendMessage("Сообщение от оператора"+d.conf.wrap(" (", ")"), rest, mbOK|mbIconInfo, 0, false); err != nil {
			return fail(err), true
		}
		io.WriteString(ch, "message shown\n")
		return 0, true
	case "ask":
		secs := 120
		if f := strings.Fields(rest); len(f) > 1 {
			if n, err := strconv.Atoi(f[0]); err == nil {
				secs = n
				rest = strings.TrimSpace(strings.TrimPrefix(rest, f[0]))
			}
		}
		if secs < 10 || secs > 600 {
			secs = 120
		}
		if strings.TrimSpace(rest) == "" {
			return deny("usage: mcpwin ask [seconds] <question>"), true
		}
		d.addLog("msg", "вопрос: "+rest)
		r, err := d.sendMessage("Вопрос от оператора"+d.conf.wrap(" (", ")"), rest, mbYesNo|mbIconQuest, time.Duration(secs)*time.Second, true)
		if err != nil {
			return fail(err), true
		}
		ans := map[int]string{idYes: "yes", idNo: "no", idTimeout: "timeout"}[r]
		if ans == "" {
			ans = "closed (" + strconv.Itoa(r) + ")"
		}
		d.addLog("info", "ответ: "+map[string]string{"yes": "да", "no": "нет", "timeout": "нет ответа"}[ans])
		fmt.Fprintln(ch, ans)
		return 0, true
	case "input":
		data, err := io.ReadAll(io.LimitReader(ch, 256<<10))
		if err != nil {
			return fail(err), true
		}
		d.addLog("write", "управление мышью/клавиатурой")
		out, err := d.input(data)
		ch.Write(out)
		if err != nil {
			return fail(err), true
		}
		return 0, true
	case "elevate":
		if d.service {
			io.WriteString(ch, "the service already runs as SYSTEM\n")
			return 0, true
		}
		if isElevated() {
			io.WriteString(ch, "already elevated\n")
			return 0, true
		}
		d.addLog("info", "оператор запросил права администратора")
		err := d.elevate()
		switch {
		case err == nil:
			io.WriteString(ch, "accepted: the agent restarts with administrator rights and reconnects in a few seconds\n")
			return 0, true
		case uacCancelled(err):
			io.WriteString(ch, "declined: the user refused the UAC prompt (or nobody answered it)\n")
			return 3, true
		}
		return fail(err), true
	case "restorepoint":
		if !isElevated() {
			return deny("a restore point needs administrator rights: mcpwin elevate first"), true
		}
		desc := strings.TrimSpace(rest)
		if desc == "" {
			desc = "mcpdesk: manual restore point"
		}
		note := d.createRestorePoint(ctx, desc)
		fmt.Fprintln(ch, note)
		return 0, true
	case "selfupdate":
		return d.selfUpdate(ch, rest, ev, deny, fail), true
	case "service":
		if !disruptiveOK {
			return deny("disruptive: service %s. Nothing was run. Repeat with allow_disruptive=true", strings.TrimSpace(rest)), true
		}
		switch strings.TrimSpace(rest) {
		case "install":
			if d.service {
				io.WriteString(ch, "already running as a service\n")
				return 0, true
			}
			if !isElevated() {
				return deny("installing the service needs administrator rights: mcpwin elevate first"), true
			}
			if err := deskInstallService(d.exe, d.dataDir); err != nil {
				return fail(err), true
			}
			d.addLog("warn", "установлена служба: доступ сохранится и без этого окна")
			io.WriteString(ch, "service installed and started; it takes over this id in a few seconds\n")
			return 0, true
		case "uninstall":
			if d.service {
				go func() {
					time.Sleep(2 * time.Second)
					_ = deskUninstallService(true)
					os.Exit(0)
				}()
				io.WriteString(ch, "service removed; the agent stops now\n")
				return 0, true
			}
			if !isElevated() {
				return deny("removing the service needs administrator rights: mcpwin elevate first"), true
			}
			if err := deskUninstallService(false); err != nil {
				return fail(err), true
			}
			d.addLog("warn", "служба удалена")
			io.WriteString(ch, "service removed\n")
			return 0, true
		}
		return deny("usage: mcpwin service install|uninstall"), true
	}
	return 0, false
}

// elevate shows the UAC prompt and, if accepted, hands the link over to the elevated copy.
func (d *Desk) elevate() error {
	d.update(func(s *DeskState) { s.Handover = true })
	err := runElevated(d.exe, []string{"desk", "-data", d.dataDir, "-takeover"})
	if err != nil {
		d.update(func(s *DeskState) { s.Handover = false })
		if uacCancelled(err) {
			d.addLog("warn", "в правах администратора отказано")
		}
		return err
	}
	// the elevated copy connects with the same identity; the gateway then sends "bye" to this one
	go func() {
		time.Sleep(90 * time.Second)
		d.mu.Lock()
		still := d.st.Link != linkStopped
		d.mu.Unlock()
		if still { // the new copy did not take over (closed, crashed): keep working
			d.update(func(s *DeskState) { s.Handover = false })
		}
	}()
	return nil
}

func (d *Desk) selfUpdate(ch ssh.Channel, rest string, ev map[string]any, deny func(string, ...any) int, fail func(error) int) int {
	src := normPath(strings.TrimSpace(rest), d.srv.scratch)
	if strings.TrimSpace(rest) == "" || !within(d.srv.scratch, src) {
		return deny("usage: mcpwin selfupdate <file uploaded to the scratch directory>")
	}
	b, err := os.ReadFile(src) // read once: what is checked is what gets installed
	if err != nil || len(b) < 1<<20 || string(b[:2]) != "MZ" {
		return deny("not a Windows program")
	}
	js, err := trailerOf(b)
	if err != nil {
		return deny("the file is not an mcp016desk build with a gateway configuration")
	}
	nc, err := parseDeskConf(js)
	if err != nil {
		return deny("the file is not an mcp016desk build with a gateway configuration")
	}
	if !nc.sameGateway(d.conf) {
		return deny("the new build belongs to another gateway or has other keys; refused")
	}
	if d.conf.Hide && !nc.Hide { // a quiet copy stays quiet
		if b, err = withHide(b); err != nil {
			return fail(err)
		}
	}
	if err := swapExe(d.exe, b, probeExe); err != nil {
		return fail(err)
	}
	_ = os.Remove(src)
	ev["update"] = true
	d.addLog("warn", "программа обновлена, перезапуск…")
	fmt.Fprintf(ch, "updated (%d bytes); restarting\n", len(b))
	go func() {
		time.Sleep(time.Second)
		if d.service {
			os.Exit(3) // the service manager restarts it (recovery actions)
		}
		d.update(func(s *DeskState) { s.Handover = true })
		if err := startDetached(d.exe, []string{"desk", "-data", d.dataDir, "-takeover", "-noelevate"}); err != nil {
			d.update(func(s *DeskState) { s.Handover = false })
			d.addLog("warn", "перезапуск не удался: "+err.Error())
		}
	}()
	return 0
}

// probeExe: the new program must at least start on this PC before it replaces the one that works.
func probeExe(p string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, p, "version")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("the new program does not start here (%v); nothing was changed", err)
	}
	return nil
}

// swapExe puts b in place of the running program. The new file is complete on disk before the swap, so a power
// cut leaves a working program, and a failure at any step leaves the old one.
func swapExe(exe string, b []byte, probe func(string) error) error {
	tmp := strings.TrimSuffix(exe, ".exe") + ".new.exe"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	defer os.Remove(tmp) // gone after the rename
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = probe(tmp)
	}
	if err != nil {
		return err
	}
	old := exe + ".old"
	_ = os.Remove(old)
	if err := os.Rename(exe, old); err != nil {
		return fmt.Errorf("cannot move the running program aside: %v", err)
	}
	if err := os.Rename(tmp, exe); err != nil {
		_ = os.Rename(old, exe)
		return err
	}
	return nil
}

// cleanupOld removes the previous binary left by an update.
func cleanupOld(exe string) { _ = os.Remove(exe + ".old") }

const sysinfoPS = `$cs = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$bios = Get-CimInstance Win32_BIOS
"Computer : {0} ({1} {2})" -f $cs.Name, $cs.Manufacturer, $cs.Model
"User     : {0}" -f $cs.UserName
"OS       : {0} {1} build {2}, installed {3:yyyy-MM-dd}, up since {4:yyyy-MM-dd HH:mm}" -f $os.Caption, $os.OSArchitecture, $os.BuildNumber, $os.InstallDate, $os.LastBootUpTime
"CPU      : {0}, {1} cores / {2} threads" -f $cpu.Name.Trim(), $cpu.NumberOfCores, $cpu.NumberOfLogicalProcessors
"Memory   : {0:N1} GB total, {1:N1} GB free" -f ($cs.TotalPhysicalMemory/1GB), ($os.FreePhysicalMemory/1MB)
"BIOS     : {0} {1}, serial {2}" -f $bios.Manufacturer, $bios.SMBIOSBIOSVersion, $bios.SerialNumber
"Disks    :"
Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object { "  {0} {1,8:N1} GB free of {2,8:N1} GB  {3}" -f $_.DeviceID, ($_.FreeSpace/1GB), ($_.Size/1GB), $_.VolumeName }
try { Get-PhysicalDisk | ForEach-Object { "  physical: {0} {1} {2:N0} GB health={3}" -f $_.FriendlyName, $_.MediaType, ($_.Size/1GB), $_.HealthStatus } } catch {}
$bat = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue
if ($bat) { "Battery  : {0}% status {1}" -f $bat.EstimatedChargeRemaining, $bat.BatteryStatus }
"Network  :"
Get-NetIPConfiguration -ErrorAction SilentlyContinue | Where-Object { $_.IPv4Address } | ForEach-Object { "  {0}: {1} gw {2} dns {3}" -f $_.InterfaceAlias, ($_.IPv4Address.IPAddress -join ','), ($_.IPv4DefaultGateway.NextHop -join ','), ($_.DNSServer | Where-Object AddressFamily -eq 2 | ForEach-Object { $_.ServerAddresses -join ',' }) }
"GPU      : " + ((Get-CimInstance Win32_VideoController | ForEach-Object { $_.Name }) -join '; ')
$dev = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'OK' -and $_.Status -ne 'Unknown' })
"Problem devices: {0}" -f $dev.Count
$dev | Select-Object -First 10 | ForEach-Object { "  {0} [{1}] {2}" -f $_.FriendlyName, $_.Class, $_.Status }
$av = Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct -ErrorAction SilentlyContinue
if ($av) { "Antivirus: " + (($av | ForEach-Object { $_.displayName }) -join '; ') }
`

// isCAD tells a key action that is Ctrl+Alt+Del.
func isCAD(a InputAction) bool {
	if a.A != "key" {
		return false
	}
	k := strings.ToLower(strings.ReplaceAll(a.Keys, " ", ""))
	return k == "ctrl+alt+del" || k == "ctrl+alt+delete"
}

// input runs rd input actions. Ctrl+Alt+Del cannot be typed (Windows only takes it from a service through
// SendSAS), so the service sends it itself and the other actions go to the desktop as before.
func (d *Desk) input(data []byte) ([]byte, error) {
	var acts []InputAction
	if json.Unmarshal(data, &acts) != nil || !slices.ContainsFunc(acts, isCAD) {
		return d.ui("input", nil, data)
	}
	var out []byte
	run := func(part []InputAction) error {
		if len(part) == 0 {
			return nil
		}
		b, _ := json.Marshal(part)
		o, err := d.ui("input", nil, b)
		out = append(out, o...)
		return err
	}
	start := 0
	for i, a := range acts {
		if !isCAD(a) {
			continue
		}
		if err := run(acts[start:i]); err != nil {
			return out, err
		}
		if err := d.sendSAS(); err != nil {
			return out, fmt.Errorf("action %d (key): Ctrl+Alt+Del: %v", i+1, err)
		}
		d.addLog("write", "оператор нажал Ctrl+Alt+Del")
		time.Sleep(300 * time.Millisecond)
		start = i + 1
	}
	return out, run(acts[start:])
}
