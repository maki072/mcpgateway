package main

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ---- shared helpers ----

func set(words ...string) map[string]bool {
	m := make(map[string]bool, len(words))
	for _, w := range words {
		for _, x := range strings.Fields(w) {
			m[x] = true
		}
	}
	return m
}

func (c Cmd) lname() string {
	if c.Resolved != "" {
		return strings.ToLower(c.Resolved)
	}
	n := strings.ToLower(c.Name)
	if i := strings.LastIndexAny(n, `\/`); i >= 0 {
		n = n[i+1:]
	}
	for _, ext := range []string{".exe", ".com", ".bat", ".cmd"} {
		n = strings.TrimSuffix(n, ext)
	}
	return n
}

// hasParam reports whether a parameter was written that PowerShell would bind to full
// (PowerShell accepts any unambiguous prefix, so "-rec" counts as "-Recurse").
func (c Cmd) hasParam(full string) bool {
	for _, a := range c.Args {
		if a.T == "param" {
			p := strings.ToLower(strings.TrimPrefix(a.V, "-"))
			if p != "" && strings.HasPrefix(full, p) {
				return true
			}
		}
	}
	return false
}

// words returns the arguments of a native command, lower-cased.
func (c Cmd) words() []string {
	w := make([]string, 0, len(c.Args))
	for _, a := range c.Args {
		w = append(w, strings.ToLower(a.V))
	}
	return w
}

func hasAny(words []string, bad map[string]bool) string {
	for _, w := range words {
		if bad[w] {
			return w
		}
	}
	return ""
}

func normType(t string) string {
	t = strings.ToLower(strings.TrimSpace(t))
	t = strings.TrimSuffix(t, "[]")
	return strings.TrimPrefix(t, "system.")
}

// ---- read-only policy (ro key) ----

var roCmdlets = set(`where-object foreach-object select-object sort-object group-object measure-object compare-object
	format-table format-list format-wide format-custom out-string out-null out-host select-string
	convertto-json convertto-csv convertto-html convertto-xml convertfrom-json convertfrom-csv convertfrom-stringdata
	test-path test-connection test-netconnection test-wsman test-computersecurechannel
	resolve-path resolve-dnsname split-path join-path convert-path find-netroute show-netfirewallrule
	write-output write-host write-warning write-error start-sleep measure-command new-timespan`)

var roGetDeny = set(`get-credential get-certificate get-pfxcertificate get-windowsupdatelog get-netview`)

var roParamDeny = map[string][]string{
	"test-computersecurechannel": {"repair", "credential"},
	"get-help":                   {"online", "showwindow"},
}

var roTypes = set(`int int16 int32 int64 long uint16 uint32 uint64 double single float decimal string char bool boolean byte
	datetime datetimeoffset timespan array hashtable pscustomobject psobject object regex math convert version ipaddress
	net.ipaddress guid xml void ordered text.encoding io.path uri text.regularexpressions.regex globalization.cultureinfo`)

// static calls: type -> allowed methods (nil = any; these types only compute values)
var roStatic = map[string]map[string]bool{
	"math": nil, "convert": nil, "string": nil, "datetime": nil, "datetimeoffset": nil, "timespan": nil, "regex": nil,
	"text.regularexpressions.regex": nil, "int": nil, "int32": nil, "int64": nil, "long": nil, "double": nil,
	"decimal": nil, "bool": nil, "char": nil, "byte": nil, "version": nil, "ipaddress": nil, "net.ipaddress": nil,
	"guid": nil, "uri": nil, "array": nil, "text.encoding": nil, "globalization.cultureinfo": nil,
	"io.path": set(`combine getfilename getdirectoryname getextension getfilenamewithoutextension getfullpath ispathrooted changeextension`),
}

var roMethods = set(`tostring trim trimstart trimend split replace contains startswith endswith substring tolower toupper
	tolowerinvariant toupperinvariant indexof lastindexof padleft padright adddays addhours addminutes addseconds
	addmilliseconds addmonths addyears subtract touniversaltime tolocaltime toshortdatestring tofiletime tofiletimeutc
	getstring getbytes gettype equals compareto match matches ismatch join containskey containsvalue getenumerator
	tochararray getvalue getvaluenames getsubkeynames opensubkey selectnodes selectsinglenode getattribute where
	getfiles getdirectories`) // no "format": WMI volumes have a method of that name; [string]::Format is a static call

type appRule func(w []string) error

func first(w []string) string {
	if len(w) == 0 {
		return ""
	}
	return w[0]
}

func firstIn(allowed string) appRule {
	ok := set(allowed)
	return func(w []string) error {
		if !ok[first(w)] {
			return fmt.Errorf("only these subcommands are read-only: %s", allowed)
		}
		return nil
	}
}

func onlyArgs(allowed string) appRule {
	ok := set(allowed)
	return func(w []string) error {
		for _, x := range w {
			if !ok[x] {
				return fmt.Errorf("argument %q is not allowed (allowed: %s)", x, allowed)
			}
		}
		return nil
	}
}

func anyArgs(w []string) error { return nil }

var roApps = map[string]appRule{
	"hostname": anyArgs, "whoami": anyArgs, "systeminfo": anyArgs, "tasklist": anyArgs, "netstat": anyArgs,
	"getmac": anyArgs, "driverquery": anyArgs, "quser": anyArgs, "qwinsta": anyArgs, "qprocess": anyArgs,
	"ping": anyArgs, "tracert": anyArgs, "pathping": anyArgs, "tree": anyArgs, "where": anyArgs, "findstr": anyArgs,
	"nslookup": func(w []string) error {
		if len(w) == 0 {
			return errors.New("interactive mode is not available")
		}
		return nil
	},
	"query":    firstIn("user session process termserver"),
	"ipconfig": onlyArgs("/all /displaydns /allcompartments"),
	"arp":      onlyArgs("-a -g -v"),
	"route": func(w []string) error {
		for _, x := range w {
			if x == "print" {
				return nil
			}
			if !strings.HasPrefix(x, "-") {
				break
			}
		}
		return errors.New("only 'route print' is read-only")
	},
	"sc":       firstIn("query queryex qc qdescription qfailure qtriggerinfo sdshow enumdepend getdisplayname getkeyname"),
	"wevtutil": firstIn("qe query-events el enum-logs gl get-log gli get-log-info ep enum-publishers gp get-publisher"),
	"schtasks": func(w []string) error {
		if len(w) > 0 && hasAny(w, set("/query")) == "" {
			return errors.New("only 'schtasks /query' is read-only")
		}
		if b := hasAny(w, set("/create /delete /change /run /end")); b != "" {
			return errors.New(b + " is not read-only")
		}
		return nil
	},
	"netsh": func(w []string) error {
		if hasAny(w, set("show")) == "" {
			return errors.New("only 'netsh ... show ...' is read-only")
		}
		if b := hasAny(w, set("set add delete reset import export install uninstall disable enable start stop trace exec")); b != "" {
			return errors.New(b + " is not read-only")
		}
		return nil
	},
	"reg":        firstIn("query"),
	"w32tm":      firstIn("/query /tz /stripchart /monitor"),
	"vssadmin":   firstIn("list"),
	"wbadmin":    firstIn("get"),
	"manage-bde": firstIn("-status"),
	"auditpol":   firstIn("/get /list"),
	"powercfg":   firstIn("/a /l /list /q /query /getactivescheme"),
	"tzutil":     firstIn("/g /l"),
	"bcdedit":    onlyArgs("/enum /v all"),
	"gpresult":   onlyArgs("/r /z /v /scope computer user"),
	"openfiles":  onlyArgs("/query /v /fo table list csv /nh"),
	"fsutil": func(w []string) error {
		s := strings.Join(w, " ")
		if strings.HasPrefix(s, "fsinfo ") || strings.HasPrefix(s, "volume diskfree") || strings.HasPrefix(s, "dirty query") {
			return nil
		}
		return errors.New("only fsinfo, 'volume diskfree' and 'dirty query' are read-only")
	},
	"net": func(w []string) error {
		for _, x := range w {
			if strings.ContainsAny(x, "=*/") {
				return errors.New("only listing forms of 'net' are read-only")
			}
		}
		switch {
		case len(w) == 1 && set("share session use user localgroup accounts start view")[w[0]]:
			return nil
		case len(w) == 2 && set("user localgroup share statistics config")[w[0]]:
			return nil
		}
		return errors.New("only listing forms of 'net' are read-only")
	},
}

// checkRO decides whether a command may run with the read-only key. Everything not listed is refused.
func checkRO(a *Analysis, extra map[string]bool) error {
	if len(a.Errors) > 0 {
		return fmt.Errorf("syntax error: %s", a.Errors[0])
	}
	if len(a.Features) > 0 {
		return fmt.Errorf("%s is not allowed in read mode", a.Features[0])
	}
	if len(a.Redirs) > 0 {
		return fmt.Errorf("redirection to %q is not allowed in read mode", a.Redirs[0].To)
	}
	for _, k := range a.Assigns {
		if k != "var" {
			return errors.New("read mode can assign only to plain variables (no properties, no drive-qualified names)")
		}
	}
	for _, v := range a.DriveVars {
		if !strings.HasPrefix(strings.ToLower(v), "env:") {
			return fmt.Errorf("variable $%s is not allowed in read mode", v)
		}
	}
	for _, t := range a.Types {
		if !roTypes[normType(t)] {
			return fmt.Errorf("type [%s] is not allowed in read mode", t)
		}
	}
	for _, m := range a.Methods {
		n := strings.ToLower(m.Name)
		if m.Static {
			allowed, ok := roStatic[normType(m.Type)]
			if !ok || (allowed != nil && !allowed[n]) {
				return fmt.Errorf("static call [%s]::%s is not allowed in read mode", m.Type, m.Name)
			}
		} else if !roMethods[n] {
			return fmt.Errorf("method .%s() is not allowed in read mode", m.Name)
		}
	}
	for _, c := range a.Commands {
		if err := checkROCmd(c, extra); err != nil {
			return err
		}
	}
	return nil
}

func checkROCmd(c Cmd, extra map[string]bool) error {
	name := c.lname()
	switch c.Kind {
	case "Block":
		return nil
	case "Cmdlet", "Function":
		if extra[name] {
			return nil
		}
		if !c.Sys {
			return fmt.Errorf("%s does not ship with Windows; not allowed in read mode (owner can add it to ro_extra_commands)", c.Resolved)
		}
		if !roCmdlets[name] && !(strings.HasPrefix(name, "get-") && !roGetDeny[name]) {
			return fmt.Errorf("%s is not a read-only command", c.Resolved)
		}
		for _, a := range c.Args {
			if a.T == "splat" {
				return fmt.Errorf("splatting (%s) is not allowed in read mode", a.V)
			}
		}
		for _, p := range roParamDeny[name] {
			if c.hasParam(p) {
				return fmt.Errorf("%s -%s is not allowed in read mode", c.Resolved, p)
			}
		}
		if name == "foreach-object" {
			blocks := 0
			for _, a := range c.Args {
				ok := a.T == "block"
				if ok {
					blocks++
				}
				if a.T == "param" {
					p := strings.ToLower(strings.TrimPrefix(a.V, "-"))
					ok = p != "" && (strings.HasPrefix("process", p) || strings.HasPrefix("begin", p) || strings.HasPrefix("end", p))
				}
				if !ok {
					return errors.New("ForEach-Object in read mode takes only script blocks: write { $_.Name } instead of a bare member name")
				}
			}
			if blocks == 0 {
				return errors.New("ForEach-Object needs a script block in read mode")
			}
		}
		return nil
	case "Application":
		if extra[name] {
			return nil
		}
		rule := roApps[name]
		if rule == nil || !c.Sys {
			return fmt.Errorf("program %q is not in the read-only list", c.Name)
		}
		for _, a := range c.Args {
			if a.T != "str" && a.T != "param" {
				return fmt.Errorf("%s: arguments must be literal in read mode", c.Name)
			}
		}
		if err := rule(c.words()); err != nil {
			return fmt.Errorf("%s: %v", c.Name, err)
		}
		return nil
	}
	return fmt.Errorf("command %q is not allowed in read mode (%s)", c.Name, strings.ToLower(c.Kind))
}

// ---- write policy (rw key) ----

const (
	lvOK = iota
	lvDisruptive
	lvForbidden
)

type Target struct {
	Path    string
	Op      string // delete | overwrite | move
	Literal bool
}

type Verdict struct {
	Level   int
	Why     []string
	Targets []Target
}

func (v *Verdict) raise(level int, format string, args ...any) {
	if level > v.Level {
		v.Level = level
		v.Why = nil
	}
	if level == v.Level {
		v.Why = append(v.Why, fmt.Sprintf(format, args...))
	}
}

var rwForbidden = set(`format-volume clear-disk initialize-disk remove-partition remove-virtualdisk remove-storagepool
	reset-physicaldisk remove-physicaldisk clear-eventlog remove-eventlog invoke-expression
	diskpart format sdelete sdelete64 bootrec bcdboot bootsect`)

var rwDisruptiveVerbs = set(`stop restart remove uninstall disable reset clear unregister suspend dismount revoke block
	format initialize disconnect close restore repair deny undo`)

var rwVerbExempt = set(`remove-item clear-content clear-host clear-variable remove-variable remove-job stop-job
	remove-pssession disconnect-pssession remove-module remove-typedata stop-transcript remove-psdrive clear-dnsclientcache
	remove-event clear-history remove-itemproperty clear-item clear-itemproperty remove-cimsession remove-psbreakpoint
	disable-psbreakpoint`)

var rwDisruptive = set(`set-service new-service add-computer rename-computer new-localuser set-localuser enable-localuser
	rename-localuser add-localgroupmember new-localgroup set-localgroup rename-localgroup set-acl
	new-netfirewallrule set-netfirewallrule enable-netfirewallrule copy-netfirewallrule rename-netfirewallrule
	set-netfirewallprofile enable-netadapter rename-netadapter set-netadapter set-netadapteradvancedproperty
	new-netipaddress set-netipaddress new-netroute set-netroute set-dnsclientserveraddress set-dnsclient set-netipinterface
	set-netconnectionprofile new-netnat install-windowsfeature add-windowsfeature enable-windowsoptionalfeature
	register-scheduledtask set-scheduledtask enable-scheduledtask start-scheduledtask set-executionpolicy
	set-mppreference add-mppreference set-date set-timezone invoke-command start-process start-job invoke-wmimethod
	invoke-cimmethod set-wmiinstance set-ciminstance add-type enable-psremoting set-disk set-partition resize-partition
	set-volume new-partition new-volume new-smbshare set-smbshare grant-smbshareaccess set-smbserverconfiguration
	set-smbclientconfiguration enable-bitlocker install-module install-package install-script update-module invoke-item
	powershell pwsh powershell_ise cscript wscript mshta rundll32 regsvr32 wsl bash psexec psexec64 psshutdown pskill
	taskkill tskill logoff tsdiscon rwinsta takeown wmic`)

var rwDisruptiveMethods = set(`delete kill terminate stop shutdown reboot win32shutdown format start invokemethod create
	setinfo deletetree remove moveto load loadfrom loadfile invoke invokescript invokereturnasis writealltext
	writeallbytes writealllines appendalltext move copy setvalue deletevalue deletesubkey deletesubkeytree
	createsubkey setaccesscontrol changestartmode stopservice startservice`)

var serviceCmds = set(`stop-service restart-service set-service remove-service suspend-service sc net taskkill stop-process`)

// cmd.exe text is not PowerShell, so it gets a plain pattern check instead of the parser
var (
	cmdForbiddenRe  = regexp.MustCompile(`(?i)\b(diskpart|sdelete(64)?|bootrec|bcdboot|bootsect)\b|\bformat(\.com)?\s+[a-z]:|vssadmin(\.exe)?\s+(delete|resize)|wbadmin(\.exe)?\s+delete|wevtutil(\.exe)?\s+(cl|clear-log)\b|bcdedit(\.exe)?\s+/(set|delete|create|import|default|bootsequence|displayorder|timeout|deletevalue|copy|store)|cipher(\.exe)?\s[^|&\n]*/w|\b(rd|rmdir|del|erase)\s+(/[a-z]\s+)*"?[a-z]:\\?"?(\s|$|\*)`)
	cmdDisruptiveRe = regexp.MustCompile(`(?i)\b(del|erase|rd|rmdir|shutdown|taskkill|netsh|wmic|schtasks|move|ren|rename|copy|xcopy|robocopy|mklink|icacls|takeown|attrib|powershell|pwsh|start|reg|sc|net)\b|[>]`)
)

var switchParams = []string{"recurse", "force", "whatif", "confirm", "verbose", "debug", "nonewline", "append", "noclobber",
	"passthru", "notypeinformation", "asbytestream", "raw", "readonly"}

func isSwitch(p string) bool {
	for _, s := range switchParams {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// bind splits arguments into named values and positionals, the way a path-taking cmdlet would see them.
func (c Cmd) bind() (named map[string]Arg, pos []Arg) {
	named = map[string]Arg{}
	for i := 0; i < len(c.Args); i++ {
		a := c.Args[i]
		if a.T != "param" {
			pos = append(pos, a)
			continue
		}
		p := strings.ToLower(strings.TrimPrefix(a.V, "-"))
		if p == "" || isSwitch(p) {
			if i+1 < len(c.Args) && c.Args[i+1].T == "var" && strings.HasPrefix("whatif", p) {
				named["whatif-off"] = c.Args[i+1] // -WhatIf:$x is not a dry run we can trust
				i++
			}
			continue
		}
		if i+1 < len(c.Args) && c.Args[i+1].T != "param" {
			named[p] = c.Args[i+1]
			i++
		}
	}
	return
}

func pick(named map[string]Arg, pos []Arg, idx int, params ...string) (Arg, bool) {
	for _, full := range params {
		for p, a := range named {
			if strings.HasPrefix(full, p) {
				return a, true
			}
		}
	}
	if idx < len(pos) {
		return pos[idx], true
	}
	return Arg{}, false
}

type writer struct {
	op      string
	params  []string
	idx     int
	dstOp   string // second target (Move-Item/Copy-Item destination)
	dstIdx  int
	dstName string
}

var writers = map[string]writer{
	"remove-item":   {op: "delete", params: []string{"path", "literalpath"}},
	"clear-content": {op: "overwrite", params: []string{"path", "literalpath"}},
	"set-content":   {op: "overwrite", params: []string{"path", "literalpath"}},
	"add-content":   {op: "overwrite", params: []string{"path", "literalpath"}},
	"out-file":      {op: "overwrite", params: []string{"filepath", "literalpath"}},
	"tee-object":    {op: "overwrite", params: []string{"filepath", "literalpath"}},
	"export-csv":    {op: "overwrite", params: []string{"path", "literalpath"}},
	"export-clixml": {op: "overwrite", params: []string{"path", "literalpath"}},
	"move-item":     {op: "move", params: []string{"path", "literalpath"}, dstOp: "overwrite", dstIdx: 1, dstName: "destination"},
	"rename-item":   {op: "move", params: []string{"path", "literalpath"}},
	"copy-item":     {dstOp: "overwrite", dstIdx: 1, dstName: "destination"},
}

var registryCmds = set(`set-itemproperty new-itemproperty remove-itemproperty rename-itemproperty clear-itemproperty
	new-item remove-item set-item clear-item rename-item copy-item move-item`)

func isMachineRegistry(p string) bool {
	p = strings.ToLower(p)
	return strings.HasPrefix(p, "hklm:") || strings.HasPrefix(p, "hkey_local_machine") || strings.HasPrefix(p, "registry::") ||
		strings.HasPrefix(p, "microsoft.powershell.core\\registry::")
}

// classifyRW grades a command for the read-write key: ok, disruptive (needs allow_disruptive) or forbidden.
// It is a guard against mistakes, not a sandbox: the rw key is an administrator.
func classifyRW(src string, a *Analysis, self []string) Verdict {
	var v Verdict
	if len(a.Errors) > 0 {
		v.raise(lvForbidden, "syntax error: %s", a.Errors[0])
		return v
	}
	low := strings.ToLower(src)
	opaque := len(a.Methods) > 0
	for _, c := range a.Commands {
		name := c.lname()
		w := c.words()
		switch c.Kind {
		case "Block":
			continue
		case "Dynamic":
			v.raise(lvDisruptive, "command name is computed at run time: %s", c.Text)
			continue
		case "Qualified":
			v.raise(lvDisruptive, "module-qualified command name: %s", c.Name)
		}
		if rwForbidden[name] {
			v.raise(lvForbidden, "%s is never run through this agent", c.Name)
			continue
		}
		named, pos := c.bind()
		whatIf := false
		for _, a := range c.Args {
			p := strings.ToLower(strings.TrimPrefix(a.V, "-"))
			if a.T == "param" && (p == "wi" || len(p) >= 4 && strings.HasPrefix("whatif", p)) {
				whatIf = true
			}
		}
		if _, off := named["whatif-off"]; off {
			whatIf = false
		}
		if whatIf && (c.Kind == "Cmdlet" || c.Kind == "Function") {
			continue // PowerShell dry run
		}
		if serviceCmds[name] {
			for _, x := range w {
				if strings.Contains(x, svcName) || strings.Contains(x, deskSvcName) {
					v.raise(lvForbidden, "the agent's own service cannot be changed through the agent")
				}
			}
		}
		verb := name
		if i := strings.IndexByte(name, '-'); i > 0 {
			verb = name[:i]
		}
		if rwDisruptive[name] || (verb != name && rwDisruptiveVerbs[verb] && !rwVerbExempt[name]) {
			v.raise(lvDisruptive, "%s", c.Resolved+c.nameIfEmpty())
		}
		classifyApp(&v, c, name, w)
		if name == "cmd" || rwDisruptive[name] {
			opaque = true
		}
		if registryCmds[name] {
			if p, ok := pick(named, pos, 0, "path", "literalpath"); ok && p.T == "str" && regKey(p.V) != "" {
				v.Targets = append(v.Targets, Target{Path: p.V, Op: "registry", Literal: true})
			}
			if p, ok := pick(named, pos, 0, "path", "literalpath"); ok && isMachineRegistry(p.V) {
				v.raise(lvDisruptive, "%s on the machine registry (%s)", c.Resolved, p.V)
				continue
			}
		}
		if wr, ok := writers[name]; ok {
			if wr.op != "" {
				if p, ok := pick(named, pos, wr.idx, wr.params...); ok {
					v.Targets = append(v.Targets, Target{Path: p.V, Op: wr.op, Literal: p.T == "str"})
				} else if wr.op != "overwrite" {
					v.raise(lvDisruptive, "%s takes its targets from the pipeline", c.Resolved)
				}
			}
			if wr.dstOp != "" {
				if p, ok := pick(named, pos, wr.dstIdx, wr.dstName); ok {
					v.Targets = append(v.Targets, Target{Path: p.V, Op: wr.dstOp, Literal: p.T == "str"})
				}
			}
		}
	}
	for _, m := range a.Methods {
		n := strings.ToLower(m.Name)
		t := normType(m.Type)
		if (t == "scriptblock" || t == "management.automation.scriptblock") && n == "create" {
			v.raise(lvForbidden, "[scriptblock]::Create hides what will run")
		} else if rwDisruptiveMethods[n] || n == "<dynamic>" {
			v.raise(lvDisruptive, "method call .%s()", m.Name)
		}
	}
	for _, r := range a.Redirs {
		v.Targets = append(v.Targets, Target{Path: r.To, Op: "overwrite", Literal: r.Literal})
	}
	if strings.Contains(low, "host_ed25519") {
		v.raise(lvForbidden, "the agent's host key is off limits")
	}
	if opaque {
		for _, d := range self {
			if d != "" && strings.Contains(low, strings.ToLower(d)) {
				v.raise(lvForbidden, "the agent's own files cannot be touched through the agent")
			}
		}
	}
	return v
}

func (c Cmd) nameIfEmpty() string {
	if c.Resolved == "" {
		return c.Name
	}
	return ""
}

func classifyApp(v *Verdict, c Cmd, name string, w []string) {
	f := first(w)
	has := func(words string) bool { return hasAny(w, set(words)) != "" }
	switch name {
	case "vssadmin":
		if f == "delete" || f == "resize" {
			v.raise(lvForbidden, "vssadmin %s destroys restore points", f)
		}
	case "wbadmin":
		if f == "delete" {
			v.raise(lvForbidden, "wbadmin delete destroys backups")
		}
	case "wevtutil":
		if f == "cl" || f == "clear-log" {
			v.raise(lvForbidden, "event logs are never cleared through this agent")
		} else if f == "sl" || f == "set-log" || f == "um" || f == "im" {
			v.raise(lvDisruptive, "wevtutil %s", f)
		}
	case "bcdedit":
		if len(w) > 0 && !set("/enum /v all /?")[f] {
			v.raise(lvForbidden, "boot configuration is never changed through this agent")
		}
	case "reagentc":
		if f == "/disable" {
			v.raise(lvForbidden, "reagentc /disable")
		}
	case "cipher":
		for _, x := range w {
			if strings.HasPrefix(x, "/w") {
				v.raise(lvForbidden, "cipher /w wipes free space")
			}
		}
	case "wmic":
		s := strings.Join(w, " ")
		if strings.Contains(s, "shadowcopy") && strings.Contains(s, "delete") {
			v.raise(lvForbidden, "shadow copies are never deleted through this agent")
		}
	case "powershell", "pwsh":
		for _, a := range c.Args {
			p := strings.ToLower(strings.TrimPrefix(a.V, "-"))
			if a.T == "param" && p != "" && (strings.HasPrefix("encodedcommand", p) || p == "ec") && !strings.HasPrefix("executionpolicy", p) {
				v.raise(lvForbidden, "-EncodedCommand hides what will run")
			}
		}
	case "cmd":
		switch {
		case cmdForbiddenRe.MatchString(c.Text):
			v.raise(lvForbidden, "cmd: %s", cmdForbiddenRe.FindString(c.Text))
		case cmdDisruptiveRe.MatchString(strings.TrimPrefix(c.Text, c.Name)):
			v.raise(lvDisruptive, "cmd: %s", cmdDisruptiveRe.FindString(strings.TrimPrefix(c.Text, c.Name)))
		}
	case "shutdown":
		if !set("/a -a /? -?")[f] {
			v.raise(lvDisruptive, "shutdown (prefer 'mcpwin reboot', which leaves time to abort)")
		}
	case "sc":
		if set("stop delete config create failure failureflag pause continue sdset control triggerinfo privs sidtype")[f] || strings.HasPrefix(f, `\\`) {
			v.raise(lvDisruptive, "sc %s", f)
		}
	case "net", "net1":
		if set("stop user localgroup accounts group computer pause")[f] && len(w) > 1 || f == "share" && len(w) > 2 || f == "use" && has("/delete /d") {
			v.raise(lvDisruptive, "net %s", strings.Join(w, " "))
		}
	case "netsh":
		if has("set add delete reset import install uninstall disable enable exec") {
			v.raise(lvDisruptive, "netsh %s", strings.Join(w, " "))
		}
	case "reg":
		if set("add delete import restore load unload copy")[f] {
			v.raise(lvDisruptive, "reg %s", f)
		}
	case "schtasks":
		if has("/create /delete /change /run /end") {
			v.raise(lvDisruptive, "schtasks %s", strings.Join(w, " "))
		}
	case "msiexec", "wusa":
		if has("/x /uninstall -x -uninstall") {
			v.raise(lvDisruptive, "%s uninstall", name)
		}
	case "dism":
		for _, x := range w {
			if strings.HasPrefix(x, "/remove-") || strings.HasPrefix(x, "/disable-") || strings.HasPrefix(x, "/cleanup-") || strings.HasPrefix(x, "/apply-") || strings.HasPrefix(x, "/enable-") {
				v.raise(lvDisruptive, "dism %s", x)
			}
		}
	case "robocopy":
		if has("/mir /purge /mov /move") {
			v.raise(lvDisruptive, "robocopy with /mir, /purge or /mov deletes files")
		}
	case "icacls", "cacls":
		if has("/grant /grant:r /deny /remove /remove:g /remove:d /reset /setowner /inheritance:r /inheritance:d /inheritance:e /restore /setintegritylevel /e /g /p /d /r") {
			v.raise(lvDisruptive, "%s changes permissions", name)
		}
	case "chkdsk":
		if has("/f /r /x /b") {
			v.raise(lvDisruptive, "chkdsk with repair options")
		}
	case "manage-bde":
		if f != "-status" && f != "" {
			v.raise(lvDisruptive, "manage-bde %s", f)
		}
	case "pnputil":
		if has("/delete-driver /remove-device /disable-device -d -f") {
			v.raise(lvDisruptive, "pnputil removes drivers or devices")
		}
	case "fsutil":
		s := strings.Join(w, " ")
		if !(strings.HasPrefix(s, "fsinfo") || strings.HasPrefix(s, "volume diskfree") || strings.HasPrefix(s, "dirty query") || s == "") {
			v.raise(lvDisruptive, "fsutil %s", s)
		}
	case "mountvol":
		if has("/d /p /r /n") {
			v.raise(lvDisruptive, "mountvol changes mount points")
		}
	case "convert", "label", "compact":
		v.raise(lvDisruptive, "%s changes a volume", name)
	}
}

func levelName(l int) string {
	return [...]string{"ok", "disruptive", "forbidden"}[l]
}

// regKey turns a PowerShell registry path (HKLM:\X, HKCU:\X, Registry::HKEY_...\X) into a reg.exe key name, or "".
func regKey(p string) string {
	p = strings.Trim(strings.TrimSpace(p), `"'`)
	l := strings.ToLower(p)
	for _, pre := range []string{"microsoft.powershell.core\registry::", "registry::"} {
		if strings.HasPrefix(l, pre) {
			p, l = p[len(pre):], l[len(pre):]
		}
	}
	roots := []struct{ in, out string }{{"hklm:", "HKLM"}, {"hkcu:", "HKCU"}, {"hkey_local_machine", "HKLM"}, {"hkey_current_user", "HKCU"}}
	for _, r := range roots {
		if strings.HasPrefix(l, r.in) {
			rest := strings.Trim(p[len(r.in):], `\/`)
			if rest == "" || strings.ContainsAny(rest, "*?[") {
				return ""
			}
			return r.out + `\` + strings.ReplaceAll(rest, "/", `\`)
		}
	}
	return ""
}
