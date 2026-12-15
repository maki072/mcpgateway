package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"os/exec"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// rd: remote help for Windows PCs running mcpdesk. Commands themselves go through ssh exec with host "pc-<id>";
// this tool covers what plain exec cannot: the list of PCs, screenshots as images, mouse and keyboard, messages.

type capBuf struct {
	b   bytes.Buffer
	max int
}

func (c *capBuf) Write(p []byte) (int, error) {
	if c.b.Len()+len(p) > c.max {
		return 0, errors.New("output too large")
	}
	return c.b.Write(p)
}

func parseDeskID(s string) (int, error) {
	s = strings.TrimSpace(strings.ReplaceAll(s, " ", ""))
	s = strings.TrimPrefix(strings.TrimPrefix(s, "pc-"), "pc")
	id, err := strconv.Atoi(s)
	if err != nil || id < 10000 || id > 99999 {
		return 0, errors.New("id: 5 digits, e.g. 48213 or pc-48213")
	}
	return id, nil
}

// deskCall runs one agent command and returns raw stdout.
func (a *App) deskCall(ctx context.Context, id int, write bool, cmd string, stdin []byte, reason string, disruptive bool, timeout time.Duration) ([]byte, string, int, error) {
	name := fmt.Sprintf("pc-%05d", id)
	h, err := a.host(name)
	if err != nil {
		return nil, "", 0, err
	}
	user, key, err := a.creds(h, write)
	if err != nil {
		return nil, "", 0, err
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := a.sshOpts(h, key)
	if write {
		args = append(args, "-o", winAgentEnv(execArgs{Reason: reason, BackupNote: "rd", AllowDisruptiv: disruptive}))
	}
	args = append(args, "-p", "22", user+"@"+h.Addr, "--", cmd)
	c := exec.CommandContext(cctx, a.cfg.SSHBin, args...)
	c.Env = cleanEnv()
	so := &capBuf{max: 40 << 20}
	var se limitedBuf
	c.Stdout, c.Stderr = so, &se
	if stdin != nil {
		c.Stdin = bytes.NewReader(stdin)
	}
	runErr := c.Run()
	code := 0
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			code = ee.ExitCode()
		} else {
			return nil, se.String(), -1, runErr
		}
	}
	stderr := strings.TrimSpace(maskSecrets(se.String()))
	if cctx.Err() == context.DeadlineExceeded {
		stderr += "\n[timeout]"
	}
	if code == 255 && so.b.Len() == 0 { // ssh itself failed: say why (desk-pipe prints "mcpdesk: ...")
		msg := stderr
		for _, l := range strings.Split(stderr, "\n") {
			if strings.HasPrefix(l, "mcpdesk: ") {
				msg = strings.TrimPrefix(l, "mcpdesk: ")
			}
		}
		return nil, stderr, code, errors.New(clip(msg, 300))
	}
	return so.b.Bytes(), stderr, code, nil
}

type shotMeta struct {
	Left, Top     int
	Width, Height int
	Scale         float64
	ImgW, ImgH    int
	Screens       string
}

type rdArgs struct {
	ID              string           `json:"id"`
	Display         int              `json:"display"`
	MaxWidth        int              `json:"max_width"`
	Quality         int              `json:"quality"`
	Actions         []map[string]any `json:"actions"`
	ScreenCoords    bool             `json:"screen_coords"`
	Text            string           `json:"text"`
	TimeoutSec      int              `json:"timeout_sec"`
	Action          string           `json:"action"`
	Reason          string           `json:"reason"`
	AllowDisruptive bool             `json:"allow_disruptive"`
	Note            string           `json:"note"`
	Name            string           `json:"name"`
	Project         string           `json:"project"`
	Region          []float64        `json:"region"`     // screenshot: [x,y,w,h] in the last picture's pixels
	Screenshot      bool             `json:"screenshot"` // input: take a screenshot afterwards
	Session         *int             `json:"session"`    // session: the Windows session to work in (0: automatic)
}

func textOut(b []byte, stderr string, code int) string {
	s := strings.TrimRight(maskSecrets(string(b)), "\n")
	if len(s) > maxOutBytes {
		s = s[:maxOutBytes] + "\n[cut]"
	}
	if code != 0 {
		s = fmt.Sprintf("exit %d\n%s", code, s)
	}
	if stderr != "" {
		s += "\n--- stderr ---\n" + clip(stderr, 4000)
	}
	return strings.TrimLeft(s, "\n")
}

func (a *App) rdRun(ctx context.Context, op string, x rdArgs) (string, map[string]any, error) {
	if a.desk == nil {
		return "", nil, errors.New("remote help (desk) is not configured on this gateway")
	}
	lf := map[string]any{"id": x.ID}
	if op == "list" {
		return a.deskList(), lf, nil
	}
	id, err := parseDeskID(x.ID)
	if err != nil {
		return "", lf, err
	}
	lf["host"] = fmt.Sprintf("pc-%05d", id)
	needReason := func() error {
		if len(strings.TrimSpace(x.Reason)) < 5 {
			return errors.New("reason is required for this op (what and why, shown in the audit log)")
		}
		lf["reason"] = x.Reason
		return nil
	}
	read := func(cmd string, to time.Duration) (string, map[string]any, error) {
		b, se, code, err := a.deskCall(ctx, id, false, cmd, nil, "", false, to)
		if err != nil {
			return "", lf, err
		}
		return textOut(b, se, code), lf, nil
	}
	write := func(cmd string, stdin []byte, disruptive bool, to time.Duration) (string, map[string]any, error) {
		if err := needReason(); err != nil {
			return "", lf, err
		}
		b, se, code, err := a.deskCall(ctx, id, true, cmd, stdin, x.Reason, disruptive, to)
		if err != nil {
			return "", lf, err
		}
		return textOut(b, se, code), lf, nil
	}
	oneLine := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	switch op {
	case "forget":
		s, err := a.deskForget(id)
		return s, lf, err
	case "note":
		s, err := a.deskNote(id, x.Note)
		return s, lf, err
	case "name":
		s, err := a.deskName(id, x.Name)
		return s, lf, err
	case "project":
		s, err := a.deskProject(id, x.Project)
		return s, lf, err
	case "chat":
		if strings.TrimSpace(x.Text) == "" {
			return a.chatText(id, 30), lf, nil
		}
		lf["text"] = x.Text
		m, err := a.chatSend(id, x.Text)
		if err != nil {
			return "", lf, err
		}
		state := "delivered to the PC"
		if !m.Sent {
			state = "the PC is offline: delivered when it connects"
		}
		return fmt.Sprintf("message #%d sent (%s)\n", m.Seq, state) + a.chatText(id, 10), lf, nil
	case "status":
		return read("mcpwin status", 30*time.Second)
	case "info":
		return read("mcpwin sysinfo", 90*time.Second)
	case "diag":
		return read("mcpwin diag", 60*time.Second)
	case "screens":
		return read("mcpwin screens", 30*time.Second)
	case "session":
		if x.Session == nil {
			return read("mcpwin sessions", 30*time.Second)
		}
		a.desk.mu.Lock()
		delete(a.desk.shots, id) // the last picture's coordinates belong to another session
		a.desk.mu.Unlock()
		return write(fmt.Sprintf("mcpwin session %d", *x.Session), nil, false, 30*time.Second)
	case "screenshot":
		s, err := a.rdShot(ctx, id, x, lf)
		return s, lf, err
	case "input":
		if len(x.Actions) == 0 || len(x.Actions) > 100 {
			return "", lf, errors.New("actions: 1-100 items like {\"a\":\"click\",\"x\":100,\"y\":200} {\"a\":\"type\",\"text\":\"...\"} {\"a\":\"key\",\"keys\":\"ctrl+s\"} {\"a\":\"scroll\",\"dy\":-3} {\"a\":\"drag\",\"x\":..,\"y\":..,\"x2\":..,\"y2\":..} {\"a\":\"wait\",\"ms\":500}")
		}
		if !x.ScreenCoords {
			a.desk.mu.Lock()
			g, ok := a.desk.shots[id]
			a.desk.mu.Unlock()
			uses := false
			for _, act := range x.Actions {
				if _, has := act["x"]; has {
					uses = true
				}
			}
			if uses && (!ok || time.Since(g.At) > time.Hour) {
				return "", lf, errors.New("take rd op=screenshot first (coordinates are in its pixels), or pass screen_coords=true")
			}
			for _, act := range x.Actions {
				for _, pair := range [][2]string{{"x", "y"}, {"x2", "y2"}} {
					if xv, ok := act[pair[0]].(float64); ok {
						act[pair[0]] = int(math.Round(g.Left + xv/g.Scale))
					}
					if yv, ok := act[pair[1]].(float64); ok {
						act[pair[1]] = int(math.Round(g.Top + yv/g.Scale))
					}
				}
			}
		}
		js, _ := json.Marshal(x.Actions)
		lf["actions"] = clip(string(auditActions(x.Actions)), 1000)
		a.deskTell(id, "оператор управляет мышью/клавиатурой")
		s, lf, err := write("mcpwin input", js, false, 120*time.Second)
		if err != nil || !x.Screenshot {
			return s, lf, err
		}
		// one call instead of input + screenshot: wait for the screen to settle, then look
		time.Sleep(700 * time.Millisecond)
		x.Region = nil // a region refers to an earlier picture, not to "what changed"
		shot, serr := a.rdShot(ctx, id, x, lf)
		if serr != nil {
			return s + "\n--- screenshot after input failed: " + serr.Error(), lf, nil
		}
		return s + "\n--- screenshot after input ---\n" + shot, lf, nil
	case "clipboard":
		switch x.Action {
		case "", "get":
			return read("mcpwin clipboard get", 60*time.Second)
		case "set":
			return write("mcpwin clipboard set", []byte(x.Text), false, 60*time.Second)
		}
		return "", lf, errors.New("clipboard action: get or set")
	case "message":
		if strings.TrimSpace(x.Text) == "" {
			return "", lf, errors.New("text is required")
		}
		lf["text"] = x.Text
		return write("mcpwin message "+oneLine(x.Text), nil, false, 30*time.Second)
	case "ask":
		if strings.TrimSpace(x.Text) == "" {
			return "", lf, errors.New("text is required")
		}
		to := x.TimeoutSec
		if to < 10 || to > 600 {
			to = 120
		}
		lf["text"] = x.Text
		return write(fmt.Sprintf("mcpwin ask %d %s", to, oneLine(x.Text)), nil, false, time.Duration(to+30)*time.Second)
	case "elevate":
		return write("mcpwin elevate", nil, false, 150*time.Second)
	case "restorepoint":
		return write("mcpwin restorepoint "+oneLine(x.Text), nil, false, 5*time.Minute)
	case "service":
		if x.Action != "install" && x.Action != "uninstall" {
			return "", lf, errors.New("service action: install or uninstall")
		}
		if !x.AllowDisruptive {
			return "", lf, errors.New("service install/uninstall changes how the PC can be reached: repeat with allow_disruptive=true")
		}
		return write("mcpwin service "+x.Action, nil, true, 2*time.Minute)
	case "update":
		if err := needReason(); err != nil {
			return "", lf, err
		}
		return a.deskPush(ctx, id, x.Reason)
	}
	return "", lf, errors.New("op must be one of: list status info diag screens session screenshot input clipboard message ask chat elevate restorepoint service update note forget")
}

// auditActions is the actions list for the audit log: typed text may be a password, so only its length is kept.
func auditActions(acts []map[string]any) []byte {
	out := make([]map[string]any, 0, len(acts))
	for _, act := range acts {
		c := maps.Clone(act)
		if s, ok := c["text"].(string); ok {
			c["text"] = fmt.Sprintf("[%d chars]", utf8.RuneCountInString(s))
		}
		out = append(out, c)
	}
	b, _ := json.Marshal(out)
	return b
}

func rdTool() tool {
	str := func(d string) map[string]any { return prop("string", d) }
	num := func(d string) map[string]any { return prop("integer", d) }
	flag := func(d string) map[string]any { return prop("boolean", d) }
	return tool{Name: "rd", Destructive: true,
		Description: "Remote help for Windows PCs running mcp016desk (users download it from the gateway page and tell their 5-digit id). " +
			"Commands: ssh op=exec host=pc-<id> (read/write like other hosts, PowerShell). ops: list — PCs, online, rights; status; info (hardware/system); diag (network); " +
			"screens; session(id[,session=N,reason]) — Windows servers with the agent installed as a service: without session lists the console and RDP sessions, with it switches screenshot/input/clipboard/message/ask to that one (0 = automatic); screenshot(id[,display 0=primary|n|-1=all,max_width,quality,region]) returns the image; region=[x,y,w,h] in the last picture zooms in (sharp, cheap) instead of a bigger full screen; input(id,actions[],reason[,screenshot=true]) — mouse/keyboard in screenshot pixels, screenshot=true returns the screen after it in the same call;" +
			"clipboard(id,action=get|set[,text,reason]); message(id,text,reason); ask(id,text[,timeout_sec],reason) → yes/no/timeout; " +
			"elevate(id,reason) — UAC prompt for the user; restorepoint(id[,text],reason) — never automatic: call it yourself only before a really risky change (registry, drivers, system files, uninstalls); skipped when the last point is < 24 h old, info shows the last one; service(id,action=install|uninstall,reason,allow_disruptive) — access without the window; " +
			"chat(id[,text]) — chat with the user at the PC: with text sends a message (shown in the agent window), without text returns the last messages (the user can answer and call the operator); " +
			"update(id,reason) — push the current build; note(id,note); forget(id).",
		Schema: obj(map[string]any{
			"op": opProp("list", "status", "info", "diag", "screens", "session", "screenshot", "input", "clipboard", "message", "ask", "elevate", "restorepoint", "service", "update", "chat", "name", "project", "note", "forget"),
			"id": str("5-digit id or pc-<id>"), "session": num("session: Windows session id to work in, 0 = automatic; omit to list"), "display": num("screenshot: 0 = primary (default), n = n-th display, -1 = all"), "max_width": num("screenshot: px, default 1024"), "region": arr("number", "screenshot: [x,y,w,h] in the last picture's pixels: zoom in at native resolution"), "screenshot": flag("input: return a screenshot after the actions"),
			"quality": num("screenshot: JPEG 20-95"), "actions": map[string]any{"type": "array", "items": map[string]any{"type": "object"},
				"description": `input: [{"a":"click","x":10,"y":20[,"button":"right","double":true]},{"a":"type","text":"..."},{"a":"key","keys":"ctrl+shift+esc"},{"a":"scroll","dy":-3},{"a":"drag","x":..,"y":..,"x2":..,"y2":..},{"a":"move"},{"a":"wait","ms":500}]`},
			"screen_coords": flag("input: x,y are screen pixels"), "text": str("message/ask/chat/clipboard set/restorepoint text"),
			"timeout_sec": num("ask: 10-600"), "action": str("clipboard: get|set; service: install|uninstall"),
			"reason": str("write ops: why"), "allow_disruptive": flag("service: confirm"), "note": str("note: label for the PC"), "name": str("name: short name the operator gave the PC (\"\" clears)"), "project": str("project: kb project of the PC, e.g. tatproj (\"\" clears); write logs go to projects/<project>/pcs/pc-<id>, hosts:\"@<project>\" includes its online PCs")}, "op"),
		Run: func(ctx context.Context, a *App, raw json.RawMessage) (string, map[string]any, error) {
			var m map[string]json.RawMessage
			if err := json.Unmarshal(raw, &m); err != nil {
				return "", nil, err
			}
			var op string
			_ = json.Unmarshal(m["op"], &op)
			delete(m, "op")
			if v, ok := m["id"]; ok && len(v) > 0 && v[0] != '"' { // a number is fine too
				m["id"] = json.RawMessage(strconv.Quote(string(v)))
			}
			b, _ := json.Marshal(m)
			var x rdArgs
			if err := decode(b, &x); err != nil {
				return "", nil, err
			}
			s, lf, err := a.rdRun(ctx, op, x)
			if lf == nil {
				lf = map[string]any{}
			}
			lf["op"] = op
			return s, lf, err
		}}
}

// deskPush sends the current client exe to a PC and has the agent replace itself with it.
func (a *App) deskPush(ctx context.Context, id int, reason string) (string, map[string]any, error) {
	lf := map[string]any{"id": id, "host": fmt.Sprintf("pc-%05d", id)}
	bin, sum, err := a.desk.binary()
	if err != nil {
		return "", lf, err
	}
	rel := fmt.Sprintf("desk/mcpdesk-update-%05d.exe", id)
	p, err := a.fsys.tmpLocalPath(rel)
	if err != nil {
		return "", lf, err
	}
	_ = os.MkdirAll(path.Dir(p), 0o750)
	if err := os.WriteFile(p, bin, 0o640); err != nil {
		return "", lf, err
	}
	defer os.Remove(p)
	if _, err := a.scp(ctx, xferArgs{Host: fmt.Sprintf("pc-%05d", id), RemotePath: "mcpdesk-update.exe", TmpPath: rel,
		Reason: "agent update: " + reason, BackupNote: "the agent keeps its previous binary as .old"}, true); err != nil {
		return "", lf, err
	}
	b, se, code, err := a.deskCall(ctx, id, true, "mcpwin selfupdate mcpdesk-update.exe", nil, reason, false, time.Minute)
	if err != nil {
		return "", lf, err
	}
	return "build " + sum[:16] + "…\n" + textOut(b, se, code), lf, nil
}
