# mcpgateway

A self-hosted [MCP](https://modelcontextprotocol.io) gateway for managing a home lab and a few remote servers from an AI assistant. One static Go binary, one SQLite file, no external services.

The gateway gives the assistant seven tools (`kb`, `fs`, `ssh`, `net`, `rd`, `login`, `status`), a searchable knowledge base about your infrastructure, and a guarded way to run commands over SSH.

## Features

- **Knowledge base (`kb`, `fs`)** – Markdown cards in SQLite with full-text search (FTS5), version history, trash and verified snapshots. Long notes can be read by section; edits can be applied as small patches instead of rewriting a whole card.
- **SSH (`ssh`)** – runs commands on registered hosts in two modes:
  - `read` – inspection only; uses a read-only key restricted on the host by `mcp-ro-shell`;
  - `write` – requires a reason and a backup note, is checked for disruptive commands and is written to the audit log.

  Supports command batches, background jobs, and gateway-side `grep | head | tail | wc | sort | uniq` filtering to keep output small.
- **Network (`net`)** – DNS lookups and TCP, HTTP and UDP requests from the gateway: any port on addresses in `net_allow_cidrs`, only TCP 80/443 on public addresses, never loopback, link-local or the gateway itself. Payloads, UDP and non-GET HTTP need `mode=write` with a reason and a backup note.
- **Remote help (`rd`)** – an AnyDesk-style agent for Windows PCs: the user downloads one exe from the gateway page, gets a 5-digit ID, and the assistant reaches the PC through the gateway (commands, files, screenshots, mouse and keyboard). See [Remote help](#remote-help-for-windows-pcs-mcpdesk).
- **Device logins (`login`)** – for a device that only takes a password. The assistant files a request (`op=request`), the user types the password on the gateway's web UI (tab «Входы», works from a phone), and the gateway signs in by itself; the assistant only gets the session id and works through `op=exec` (SSH) or `op=http` (web). Passwords stay in the gateway's memory for the session (default 30 min, at most 8 h), are never logged or returned and are masked in output; nothing is installed on the device.
  - SSH: password or keyboard-interactive, with a one-time code if the device asks (`otp`); one master connection carries all commands; `sudo` or `su` on demand (`elevate`, then `as_root`); a dropped connection is re-opened with the stored password (not after a one-time code). Host keys are trusted on first use (`devlogin_known_hosts` next to the state file).
  - Web: `basic`, `digest`, `bearer` (token), `header` (API key in a named header), `form` (an HTML login form; hidden fields such as CSRF tokens and pre-login cookies are carried over) and `json` (an API login; cookies, or a token from `token_path` sent as `Authorization: Bearer` or in `header_name`). Requests go only to the login's origin; non-GET needs `mode=write`.
  - Through a PC (`via=pc-<id>`): devices on the LAN of a remote-help PC, relayed by its agent (private addresses only; `mcpwin` 0.2.6+).
  - Not covered: logins that hash the password in the page's JavaScript (use the device's API instead), CAPTCHAs, telnet and serial consoles.
- **Status (`status`)** – gateway state and a compact, filterable audit log.
- **OAuth 2.1** (dynamic client registration, PKCE) for MCP clients, a web UI, and Cloudflare Turnstile on remote login.
- **Safe output** – private keys, tokens and passwords are masked in command output and in the audit log; large outputs are trimmed to the start and the end.

## Repository layout

| Path | Contents |
|---|---|
| `src/` | Go sources, web UI (`ui.html`, embedded), unit and end-to-end tests |
| `bin/mcpgw-linux-amd64` | Prebuilt Linux binary, checksum in `bin/SHA256SUMS` |
| `winagent/` | `mcpwin`, the agent for Windows hosts (separate Go module) |
| `bin/mcpwin-windows-amd64.exe` | Prebuilt agent, checksum in `bin/SHA256SUMS` |
| `winagent/view/` | `mcp016view`, the screen-control module (live screen, input, files), downloaded by the agent on demand |
| `opapp/` | `mcp016op`, the operator's Windows app (WebView2 window over the web UI, direct connections) |
| `deploy/` | systemd units, nftables rules, LXC install script, certificate renewal scripts, `mcp-ro-shell`, `config.example.json` |

## Build

Go 1.24 for the gateway, Go 1.26 for the Windows modules (`winagent/`, `opapp/`), no CGO. The build is reproducible: the same sources and flags give a bit-identical binary.

```
cd src
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -buildvcs=false -trimpath -ldflags="-s -w" -o ../bin/mcpgw-linux-amd64 .
sha256sum ../bin/mcpgw-linux-amd64
```

Expected SHA-256 for v0.9.4:
`5300029010d06062ab4082b37421516dedd9682e19c5d111b96108a5609a9955`

Windows parts (same flags, `GOOS=windows`; checksums of all four files in `bin/SHA256SUMS`):

```
cd winagent && go build -buildvcs=false -trimpath -ldflags="-s -w" -o ../bin/mcpwin-windows-amd64.exe .
cd winagent && go build -buildvcs=false -trimpath -ldflags="-s -w -H windowsgui" -o ../bin/mcp016view-windows-amd64.exe ./view
cd opapp    && go build -buildvcs=false -trimpath -ldflags="-s -w -H windowsgui" -o ../bin/mcp016op-windows-amd64.exe .
```

## Test

```
cd src
go vet ./... && go test ./...
python3 e2e_test.py ./mcpgw && python3 e2e_remote.py ./mcpgw
python3 e2e_ui.py ./mcpgw      # needs Python Playwright with Chromium
```

## Deploy

1. Copy `deploy/config.example.json` to `/etc/mcpgw/config.json` and adjust hosts and addresses (the values in the example are placeholders).
2. Install the binary, the systemd units and the nftables rules; `deploy/install-lxc.sh` covers an LXC container.
3. On every host that should accept read-only SSH, install `deploy/mcp-ro-shell` and bind the read-only key to it with `command="/usr/local/sbin/mcp-ro-shell",restrict` in `authorized_keys`.

### `mcp-ro-shell`

A small bash forced command, not a service. It allows a fixed list of inspection commands (`ls`, `cat`, `ps`, `systemctl status`, `docker ps`, `zpool status`, ...), optionally piped into simple filters or joined with `;` (each part is checked on its own), and refuses everything else, including quoting, redirection, `&&`, `||` and substitution. It is a second lock on the host, independent of the checks in the gateway.

## Windows hosts: `mcpwin`

`winagent/` is a Windows service (one Go binary, `bin/mcpwin-windows-amd64.exe`) that lets the gateway manage a Windows server. It speaks SSH itself, so the gateway talks to it like to any other host (`ssh` exec, `scp`), but it is not a general SSH server: no shell, no pty, no forwarding, and it answers only the gateway.

- **Who can connect** – only addresses in `allow_from` (other connections are closed before SSH starts, and the installer adds a firewall rule for the same addresses), only the two gateway keys.
- **Read key** – the command text is parsed with PowerShell's own parser and every command in it must be on the read-only list: `Get-*` from modules that ship with Windows, filters and formatters, and a fixed set of native tools with read-only arguments (`ipconfig /all`, `sc query`, `wevtutil qe`, `netsh ... show`, `reg query`, ...). Redirection, method calls outside a short list, .NET types, `&` with a computed name, functions, property assignment and `$PSDefaultParameterValues` are refused. The process also runs with a token that has no privileges (no shutdown, debug, backup or take-ownership).
- **Write key** – full PowerShell as LocalSystem, graded before it runs:
  - *forbidden* (never run): disk and volume wiping, deleting shadow copies or backups, clearing event logs, boot configuration, `Invoke-Expression`, `-EncodedCommand`, deleting or moving a drive root, `Windows`, `Program Files`, `ProgramData`, `Users` or a path from `protected_paths`, and anything aimed at the agent itself;
  - *disruptive* (needs `allow_disruptive=true` on the gateway call): stopping or restarting services and processes, reboot, users and groups, firewall and network settings, machine registry, scheduled tasks, uninstalling, deletes whose target is not a literal path;
  - everything else runs.
- **Backups** – files that a command is about to delete or overwrite (literal paths of `Remove-Item`, `Set-Content`, `Out-File`, `Move-Item`, `>`, uploads, `mcpwin write`) are copied to `C:\ProgramData\mcpwin\backup\<id>` first; `mcpwin restore <id>` puts them back. A tree above the size limit is deleted only with `allow_disruptive=true`.
- **Limits** – every command runs in a job object and is killed when it ends, exceeds `max_runtime_sec`, or the gateway disconnects, so nothing is left running. Write commands run one at a time.
- **Audit** – `C:\ProgramData\mcpwin\audit.log` (JSON lines: key, command, verdict, reason and backup note from the gateway, backup id, exit code).

Built-in commands: `mcpwin help | info | check <command> | backups | audit | write <path> | append <path> | restore <id> | reboot [s] | poweroff [s] | abort`. `mcpwin check` shows how a command would be judged without running it.

The write-mode checks guard against mistakes; they are not a sandbox. The write key is an administrator of the host, like the `rw` key of a Linux host.

### Install

On the Windows host, in an elevated prompt (the two public keys are the gateway's `<set>_ro.pub` and `<set>_rw.pub`):

```
mcpwin-windows-amd64.exe install -allow-from <gateway address> -ro-key "ssh-ed25519 AAAA..." -rw-key "ssh-ed25519 AAAA..."
```

It copies itself to `C:\Program Files\mcpwin`, writes `C:\ProgramData\mcpwin\config.json` (see `deploy/mcpwin.config.example.json`), creates the host key, the `mcpwin` service and the firewall rule, and prints the `known_hosts` line. Running `install` again upgrades the binary and keeps the config. `mcpwin uninstall` removes the service and the rule.

On the gateway add the printed line to `known_hosts` and the host to `config.json`:

```json
"win1": { "addr": "192.0.2.20", "port": 2222, "desc": "Windows Server", "os": "windows", "scp_legacy": true,
          "ro_user": "mcp", "ro_key": "/etc/mcpgw/keys/win_ro", "rw_user": "mcp", "rw_key": "/etc/mcpgw/keys/win_rw" }
```

`"os": "windows"` makes the gateway pass `allow_disruptive`, the reason and the backup note to the agent (needs gateway v0.2.4). File paths for `download`/`upload` are written with forward slashes: `C:/inetpub/web.config`.

### Build and test

```
cd winagent
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
  go build -buildvcs=false -trimpath -ldflags="-s -w" -o ../bin/mcpwin-windows-amd64.exe .
go vet ./... && go test ./...      # on Windows: the tests use the real PowerShell parser
```

## Remote help for Windows PCs: `mcpdesk`

The same `mcpwin` binary has a second role: a remote-help agent for desktop PCs, in the spirit of AnyDesk but reachable only by the gateway. A user opens the gateway's main page (no login), downloads `mcp016desk.exe` (with the 016.help icon) — or the quiet build `help.exe` (button "скрытая"), whose window, messages and diagnostics never show the server name or address (`"hide": true` in the configuration block; a remote update keeps it quiet) and runs it. The console window shows a 5-digit ID, whether the gateway link is up and whether the operator is working right now. The assistant then uses the `rd` tool (or `ssh` with host `pc-<id>`).

**How it connects.** The agent listens on nothing. It dials out to the gateway over TLS (WebSocket at `/agent/link`), so it works behind NAT and through the system proxy (environment variables, the Internet Options manual list, PAC/WPAD, `netsh winhttp`, HTTP CONNECT with Basic auth). For every operator session the gateway asks the agent to open a stream (`/agent/stream`, one-time token), and OpenSSH on the gateway runs over it (`ProxyCommand mcpgw desk-pipe`). Inside the tunnel the agent is the `mcpwin` SSH server with the same rules as above: ro/rw gateway keys, the PowerShell policy, backups, job objects and an audit log.

**Who can connect.** Only the gateway: the exe carries the gateway URL and the two public keys in a trailer that the gateway appends when it serves the download (optionally also TLS SPKI pins, `tls_pin`). The agent's identity is an ed25519 host key; the gateway checks a signed challenge and pins the key in `desk_known_hosts`. The ID is derived from the hardware (MachineGuid + SMBIOS UUID); the gateway assigns another one on a collision. Registrations and downloads are rate-limited per address, and `agent_cidrs` can restrict both.

**Rights.** At start the agent asks for UAC; if the user declines, it works with the user's rights and can ask again later (button `A`, or `rd elevate`). The elevated copy takes the ID over from the old one.

**Safety.**
- Reboot, shutdown, killing processes the agent did not start, uninstalling software and other *disruptive* commands need `allow_disruptive=true` on the call (a decision of the operator, not of the person at the PC, who may be away). *Forbidden* commands never run.
- Before the first disruptive change of a run the agent creates a System Restore point (when elevated). Registry keys named in a write command are exported first and restored with `mcpwin restore`.
- The PC does not go to sleep while the agent window is open (the display stays on while the operator works). As a service it stays awake only during work plus 15 minutes.
- Write calls through `rd` need a `reason`. The user sees the operator's activity in the window log and can pause the link (`P`) or quit (`Q`) at any time.

**Console.** Colours, mouse support (click buttons, e.g. «Копировать ID» next to the ID; scroll the log) and hotkeys that work in any keyboard layout: `C` copy ID, `A` admin rights, `P` pause, `D` diagnostics, `R` reconnect, `S` service, `Q` quit.

**Diagnostics.** When the agent cannot connect, it checks the network on its own and shows one plain sentence with a hint: no network, no address from DHCP, router down, no internet, DNS broken, only Russian sites reachable, proxy down, clock wrong, TLS interception by an antivirus, gateway blocked or down. `D` shows the full report (adapters, router ping, pings to 77.88.8.8 / 8.8.8.8 / 1.1.1.1, DNS and HTTPS to ya.ru, vk.com, google.com, cloudflare.com, proxy, and gateway DNS/TCP/TLS), also when connected.

**Service.** Button `S` installs the agent as the `mcp016desk` Windows service (unattended access, survives reboots; the exe goes to `%ProgramFiles%\mcp016desk`, data to `%ProgramData%\mcpdesk`). Screenshots, input, clipboard and messages then run through a helper in the user's session. The window then shows the service's state (ID, link, operator, log) and its buttons (pause, diagnostics, reconnect) go to the service: it publishes its status in `%ProgramData%\mcpdesk\public` (users: read only) and reads requests from `public\cmd.txt`, the one file there users may write. With the service installed, a shortcut «Удалённая помощь 016» on the shared desktop opens this window. The same button removes the service, and the window carries on by itself.

**`rd` tool operations:** `list`, `status`, `info`, `diag`, `screens`, `session` (Windows servers: list the console and RDP sessions, pick one), `screenshot` (returns the image, 1024 px wide by default; `region=[x,y,w,h]` in the last picture zooms in at native resolution), `input` (mouse and keyboard in screenshot coordinates; `screenshot=true` returns the screen after it in the same call), `clipboard`, `message`, `ask` (a yes/no question to the user), `chat` (send a message to the user, or read the conversation), `elevate`, `restorepoint`, `service`, `update` (upload a new exe; it must belong to the same gateway), `note`, `forget`. Commands and files go through `ssh` with host `pc-<id>`.

### Gateway setup

```
ssh-keygen -t ed25519 -N "" -f /etc/mcpgw/keys/desk_ro
ssh-keygen -t ed25519 -N "" -f /etc/mcpgw/keys/desk_rw
```

```json
"desk": { "binary": "/usr/local/share/mcpgw/mcpwin-windows-amd64.exe",
          "ro_key": "/etc/mcpgw/keys/desk_ro", "rw_key": "/etc/mcpgw/keys/desk_rw" }
```

To upgrade a running gateway in place, copy `bin/mcpgw-linux-amd64`, `bin/mcpwin-windows-amd64.exe` and `deploy/desk-enable.sh` into the container and run the script as root: it keeps backups, creates the keys there, adds the `desk` block (set `AGENT_URL=` when agents must dial another address than `public_url`), restarts the service and rolls back if `/agent/ping` does not answer.

Optional: `name` (shown to users, default the host of `public_url`), `agent_url` (default `public_url`), `agent_cidrs`, `tls_pin`, `max_agents` (2000), `max_online` (300), `forget_days` (30), and the paths `registry`, `known_hosts`, `socket` (default next to `state_file`). The page and `/dl/mcp016desk.exe` (old links to `/dl/mcpdesk.exe` still work) are on the gateway's main listener.

End-to-end test on Windows (needs Git for Windows' `ssh`): `cd src && MCPDESK_E2E=1 go test -run DeskE2E .`

**Live screen control (`mcp016view`).** The operator opens a PC's screen from the web UI («Компьютеры» → «🖥 Экран», page `/ui/view?id=<id>`) or from the operator app; both have the same features. The screen module is a separate exe so that the agent stays small: the gateway pushes it to the PC on the first screen session (checked by SHA-256, kept in `%LOCALAPPDATA%\mcpdesk\modules` or, for the service, next to the service exe), or it comes inside the downloaded program: with `view_binary` set, `/dl/mcp016desk.exe` and `/dl/help.exe` both carry it. The user is asked (Yes/No, 60 s) only if the PC has «спрашивать пользователя» ticked; otherwise the operator connects at once. An orange frame around the screen shows the session; the agent's window logs it.

- Picture: codec chosen automatically — AV1 on the GPU, H.264 on the GPU (NVIDIA, Intel, AMD through Media Foundation), Windows' software H.264, or lossless-ish tiles (PNG/JPEG) — and switchable by hand in the viewer. Capture by DXGI Desktop Duplication (GDI fallback); it follows the secure desktop, so UAC prompts and the lock screen are visible when the service runs. Flow control by viewer acknowledgements, bitrate adapts to the link; a still picture is sharpened by a lossless tile layer over the video. Browsers decode with WebCodecs (Chrome, Edge, Firefox 130+, Safari 17+); without it the viewer switches to tiles.
- Input: mouse, wheel, keyboard by scan code (the PC's own layout applies), «Напечатать текст» for any text, Win/Alt+Tab and others in full screen (Keyboard Lock) or in the app, Ctrl+Alt+Del when the service runs («Клавиши» menu or Ctrl+Alt+End). Clipboard text both ways. Several monitors, scale 100/75/50 %, view-only mode.
- Files: browse the PC's disks, download, upload (button or drag and drop onto the screen), new folder, rename, delete.
- Chat: the operator writes in the web UI, the viewer or with `rd op=chat`; the user sees it in the agent's window (key «Чат»; the service shows a message box) and answers there or presses «Позвать оператора». Messages to an offline PC are delivered when it connects; history is kept per PC (`desk_chat/`, last 300). Unread messages mark the «Компьютеры» tab and raise a notice in the app.
- Operator app `mcp016op.exe` (`/ui/api/opapp`, after login): the gateway's web UI in a WebView2 window with the address built in, the list of PCs with search, names, notes and favourites (★), each screen in its own window, notices about chat messages, Win/Alt+Tab sent to the PC. **Direct connection**: when the PC can reach the operator's machine (same LAN, VPN, or a port the operator's router opened by UPnP), the app listens with a throw-away TLS certificate, the offer (addresses, fingerprint, one-time token) goes to the PC through the gateway session, and the module dials out to the app; picture and input then skip the gateway, and fall back to it if the direct link breaks. Windows asks once to allow the app through the firewall.
- Config: `"view_binary": "/usr/local/share/mcpgw/mcp016view-windows-amd64.exe"` and `"op_binary": "/usr/local/share/mcpgw/mcp016op-windows-amd64.exe"` in the `desk` block (`deploy/desk-enable.sh` sets them when the files are there). Screen sessions need agent 0.3.0+ (`rd op=update`).

**Limits.** The exe is not code-signed, so SmartScreen and some antiviruses warn on first run; signing it is recommended. NTLM/Kerberos proxy authentication is not supported (Basic only). Ctrl+Alt+Del can be sent only when the agent runs as the service.

## Changelog

### mcp016op 1.1.1 + mcp016view 1.0.6 (gateway 0.9.4 and mcpwin 0.4.1 unchanged)
- Operator app: the functions the page can call (notices, new windows, the address form, the direct connection) answer only to pages of the gateway; a page of another address that the window is sent to gets nothing. This needs a patched copy of go-webview2 in `opapp/third_party/go-webview2` (see `LOCAL_PATCH.md` there). The gateway address must be `https://` (`http://` only for localhost); one page can open at most 6 windows.
- Direct connection: the port answers only while an offer is waiting and holds at most 16 handshakes at a time; a connection that arrives just after the page gave up is closed; host-only adapters (Hyper-V, VMware, Docker, WSL) are not offered to the PC.
- UPnP: the router's description and control address must be that of the device that answered on the local network, redirects are not followed, carrier-grade NAT addresses are not taken for outside ones; the port mapping is removed on exit in every case.
- Screen module: the operator's address no longer appears in the log shown on the PC (normal and hidden version).
- `deploy/desk-enable.sh`: a failed start now restores the old gateway (also while it is running), the config, the unit file and the exe files; checks `SHA256SUMS` when it is next to the files; `test-desk-enable.sh` tests the rollback. `mcpgw-renew-cert` checks that key and certificate match and keeps the previous pair; refuses a `cloudflare.env` that is not `600 root`. `install-lxc.sh` checks `lego.xz` against `LEGO_SHA256`.
- `deploy/mcpwin.config.example.json` is valid JSON now. `nftables.conf` lets IPv6 neighbour discovery through and limits new connections per address; `mcpgw.service` has seven more sandbox options.
- `mcp-ro-shell`: `sensors -s` and `ping` without `-c` or with flood options are refused.

### v0.9.4 + mcpwin 0.4.1 + mcp016view 1.0.5
- Security and reliability hardening of the Windows agent; **update recommended** on servers with `mcpwin` and on PCs with mcp016desk (normal and hidden).
- Read mode: some commands that can change the system passed the check of the read-only key; they are refused now. Writing to `$PSDefaultParameterValues`, `ForEach-Object` without a script block and `.psbase`/`.psadapted` are not accepted, and `.Replace()` works on text only.
- Installing the service: a `%ProgramData%\mcpdesk` folder prepared by a non-administrator is moved aside (`mcpdesk.foreign-<time>`) instead of being used.
- The screen module starts only if its full SHA-256 is the one the gateway named or this program carries. Long screen sessions no longer crash it after many capture restarts.
- `tls_pin` counts only certificates of the verified chain; a pinned root certificate works too.
- Pause also stops a screen or device session that is just being opened.
- Remote update: the new program is written completely and started once for a check before it replaces the old one.
- Hidden version: the server address no longer appears in two error messages.
- Files from the operator app: an upload does not touch an existing `.part` file and replaces the old file in one step; the agent's key is not available there either.
- Backups on PCs with mcp016desk are deleted after 30 days, as on servers (before, they were kept forever).
- Screen input: key and button releases are not lost under load. A clipboard text that a password manager marks as private stays on the PC.
- WebSocket (gateway and agent): memory is taken as data arrives, not by the announced length.

### v0.9.3
- Knowledge base: parallel edits of one note (`fs op=patch`, `append_section`, `kb op=log`, saving in the web UI) no longer overwrite each other; `kb op=log` no longer cuts a card longer than 256 KiB.
- `kb op=find` and the index filter logs, folders and tags before the result limit: a note is no longer hidden by hundreds of matching log entries.
- Reading notes no longer waits for a backup or an export.
- Signing out or changing the password closes the PC screens opened from that web session.
- Uploads: a failed one leaves the previous file untouched, a slow one is no longer cut after 30 s, and 512 MiB of the disk stay free.
- A tenth of the connection limit is kept for the trusted networks. Imported archives may unpack to 512 MiB at most. Names of new notes and files: up to 240 bytes per part, no control characters.
- The password page says that MCP clients have to be connected again after a change (so since v0.9.2).
- The Windows programs are unchanged.

### v0.9.2
- Security and reliability hardening of the gateway; **upgrade recommended**. Also copy the new `deploy/mcp-ro-shell` to every host that uses it: upgrading the gateway does not change it.
- `login op=exec` with `mode=read` refuses commands that look like changes (`mode=write` with a reason runs them); dangerous `stdin` in write mode needs `allow_disruptive`, like the command itself.
- `login kind=ssh` to an alias from `hosts` requires the host key to be in `known_hosts`, as `ssh op=exec` does.
- Changing the gateway password signs out every MCP client: connect them again.
- Secrets are masked in more forms (command-line options, URLs, hex and Base64 in device answers); text typed through `rd input` is logged only by its length.
- A device that does not answer no longer holds up other logins. One tool call runs for at most 10 minutes; longer work goes to `background=true`.
- The Windows programs are unchanged.

### v0.9.1 + mcpwin 0.4.0 + mcp016op 1.1.0
- Web UI, computers: project chips with counts and «only online», the project is picked right in the row, columns sort on a click (ascending, descending, default order), a «version» column marks PCs older than the client the gateway serves; Enter in the search opens the first match.
- Web UI: new look; the sign-in and password forms are real forms, so the browser offers to save the password.
- mcp016desk (normal and hidden): a tray icon. A message from the operator opens a small window with an answer field. With the service the icon runs in the user's session with the user's rights (`desk-tray`); on the sign-in screen the message box stays.
- mcp016op: a tray icon; closing the main window hides it there, «Выход» in the icon's menu ends the program; a second start brings the running window up.

### v0.9.0
- Device logins: the assistant chooses how to talk to a device, at `login op=request` or on an open session with the new `op=set` (no new password): `mode=auto|shell|exec`, `profile`, `pty`, `term`, `cols`/`rows`, `prompt_regex`, `pager`/`pager_regex`, `confirm_regex`, `newline`, `kex`/`host_key_algs`/`ciphers`/`macs`, timeouts. `op=status` shows what is in effect.
- Profiles `qtech-rgos`, `qtech-fastpath`, `qtech-qsr`, `linux`; the config may add or replace them (`login_profiles`) and bind addresses to them (`login_targets`). A target found to need a shell is remembered (`devlogin_shell_targets.json` next to the state file; `mode=exec` forgets it).
- In `auto`, `configure terminal` or `vlan database` in write mode moves the login to a shell, so the configuration mode survives between calls (Qtech QSW-6910, RGOS).
- Shell mode: `stdin` lines are typed one by one (up to 200; stops at an error, question or timeout). Commands that change a switch need `mode=write`, `reload`/`erase`/`delete` also `allow_disruptive`; in configuration mode a read call may only `show`/`exit`/`end` (before, it sent `end` itself).

### v0.8.5
- Device logins to CLIs that ignore a command sent on a channel of its own (Qtech QSW-3310, FASTPATH: only the prompt and exit 255, or silence): before the first command the gateway tries a harmless `echo` and, if the device does not run it, signs in again with an interactive shell. `login op=request ... shell=true` asks for that shell from the start.
- Shell mode no longer returns at a prompt left over from sign-in: it waits for the command's echo first. A result says `exit 0 (shell)`, or `exit 1 (shell)` on a CLI error message; a yes/no question is returned as `waiting_for_input` after 1.5 s.

### `mcp016view` 1.0.4
- Screen: when the hardware encoder fell behind and caught up, two coded frames went to the browser as one; the decoder takes one at a time. Each frame is now sent separately.

### v0.8.4
- Screen page: when the PC shows no pointer (Windows hides it on a machine with no mouse, typical for servers), the operator's own pointer stays visible instead of none at all.

### v0.8.3
- Screen page: in Firefox and Safari a click no longer brings up the browser's «Paste» button (the page read the clipboard on every click there); Ctrl+V sends the text through the paste event. A mouse button whose release the page missed is released on the PC.
- Windows servers (`mcpwin` 0.3.4, installed as a service): screen control works in RDP sessions, not only at the console. By default the console when someone is logged on there, else a connected RDP session; the screen page has a list of sessions, and `rd op=session` picks one for screenshots, input, clipboard and messages.

### v0.8.2
- Screen (`mcp016view` 1.0.3): the first DXGI frame after opening or switching a monitor could be all black and was sent as the picture; a failed map of that frame could crash the module. Both are handled now.
- The ✕ button of the screen page closes the tab (or returns to the panel when the browser does not allow closing).

### v0.8.1
- Two download links only, normal and hidden; both carry the screen-control module (when `view_binary` is set). The `-full.exe` addresses still work but are not shown.

### v0.8.0
- Automatic agent updates: a PC that connects with an older version than the client exe on the gateway gets the same update as `rd update` once it is idle (no operator session, access not paused). One attempt per version and PC until the gateway restarts; each one is in the audit log as `desk_autoupdate`. Updates are by version number only, so bump `mcpwin`'s version for every released build.
- Switch it off per PC in the web UI («не обновлять программу автоматически») or for all with `"no_auto_update": true` in the `desk` block.
- `mcpwin` 0.3.3. Builds older than it carry no version mark: with such an exe on the gateway nothing is updated automatically.

### v0.7.3
- Ctrl+Alt+Del reaches the PC: Windows accepts SendSAS only from a service, so the screen module now asks the agent service to send it (`mcpwin` 0.3.2, `mcp016view` 1.0.2). The real Ctrl+Alt+Del never leaves the operator's PC; in the viewer Ctrl+Alt+End stands in for it (as in RDP), besides «Клавиши → Ctrl+Alt+Del». `rd input` with `{"a":"key","keys":"ctrl+alt+del"}` now works too (sent by the service).

### v0.7.2
- The operator app is built with the address it was downloaded from (host and port), not `public_url`: it works where the web UI is reached on another port.

### v0.7.1
- Screen sessions no longer end after a second or two: the module crashed when the NVIDIA H.264 encoder answered without a frame; an encoder fault now switches to the next codec instead of ending the session (`mcp016view` 1.0.1).
- The user is no longer asked before every screen session: only PCs with «спрашивать пользователя» ticked ask (the orange frame and the agent window still show the session).
- `mcpwin` v0.3.1: a crash of the screen module is shown in the agent window and kept in its audit log.
- The end-to-end test now runs a live screen session through the gateway, the agent and the real module.

### v0.7.0
- Live screen control for remote-help PCs: viewer page `/ui/view` and the `mcp016view` module (H.264/AV1 on the GPU, software H.264 or tiles, chosen automatically or by hand; input, clipboard, files, several monitors, secure desktop). Agents get the module on demand; full downloads `/dl/mcp016desk-full.exe` and `/dl/help-full.exe` carry it inside. The main page lists the SHA-256 of all four downloads.
- Chat between the operator and the user at the PC (web UI, viewer, `rd op=chat`, agent window), with unread marks and notices.
- «Компьютеры»: favourites, «Экран» button, chat, the «спрашивать пользователя» setting per PC, links to the full builds and the operator app.
- Operator app `mcp016op` (Windows, WebView2) with direct connections over LAN/VPN/UPnP.
- Logins from trusted networks are locked per address after 5 failures (was: one lock for everyone).
- `mcpwin` v0.3.0: screen sessions (module download, start in the user's session from the service, consent question, orange frame), chat screen, service commands `chat` and `call`.

### v0.6.5
- Device logins work with switch and router firmware that refuses a command on an open connection (`Session open refused by peer`): the gateway signs in again and keeps one interactive shell, typing commands into it (pager answered, echo and prompt removed; the result shows the prompt instead of an exit code; no `as_root`/`stdin` there).

### v0.6.4
- Fixed: `login kind=ssh` through a PC (`via=pc-<id>`) never connected («Connection closed by UNKNOWN port 65535»): ssh's ProxyCommand inherited the askpass variable and ran as the password helper instead of the pipe.

### v0.6.3
- A failed `login kind=ssh` says why: the last lines of ssh's output (for a login through a PC this includes the agent's reason) instead of only «Connection closed by UNKNOWN port 65535»; the full output goes to the gateway journal, with secrets masked.

### v0.6.2
- Web UI: no more automatic sign-out after 15–30 minutes of inactivity (4–8 hours at most). A session now lasts 30 days, until «Выйти», a passphrase change or a gateway restart; sessions from outside the trusted networks stay bound to the client address.

### v0.6.1
- `login kind=ssh` also connects to devices with old SSH firmware (switches, routers): `ssh-rsa` host keys, SHA-1 key exchange and MAC, CBC ciphers are allowed in addition to the modern ones, which stay preferred. Only for device logins; the gateway's own hosts are unchanged.

### v0.6.0
- Device logins through a PC: `login op=request ... via=pc-<id>` reaches a device on that PC's local network (router, NAS, printer) through its mcp016desk agent, by SSH or web. The agent connects only to private addresses (RFC 1918, CGNAT, link-local, IPv6 ULA), never to the internet or the PC itself; pausing access in the window stops it; the window shows «оператор вошёл на устройство в вашей сети: <адрес>». Host keys are kept per PC (LAN addresses repeat across sites). Needs `mcpwin` 0.2.6 (`rd op=update`).
- `mcpwin` v0.2.6: relays those connections.

### v0.4.2
- Secret masking no longer hides values of settings that only name a secret (`password-authentication: yes-if-no-key`, `true`, `required`, …); real values are still masked.

### v0.4.1
- `mcpgw setup` hides the passphrase again while it is typed (stty ran without the terminal, so the input was echoed).

### v0.4.0
- Device logins: the `login` tool and the web UI tab «Входы» (see [Features](#features)). The assistant never sees the device password: the user enters it on the page, the gateway authenticates and keeps the session in memory.

### v0.3.5
- `mcpwin` v0.2.4: no automatic system restore point before disruptive commands any more (it cost minutes). `mcpwin restorepoint` / `rd op=restorepoint` is the only way, called by Claude before a really risky change; it first reads the last point and skips (saying when it was made) if it is younger than 24 h. `rd info` shows the last restore point.

### v0.3.4
- Projects for PCs: a PC can be put into a kb project (web UI «Компьютеры»: picker with the `projects/` folders of the kb or a new one, project filter; `rd op=project`). Write-mode `ssh` to the PC then logs by default to `projects/<project>/pcs/pc-<id>`, and `hosts:["@<project>"]` includes the project's online PCs. `rd list` shows `project=`.

### v0.3.3
- `mcpwin` v0.2.3: installing the service puts a shortcut «Удалённая помощь 016» on the desktop shared by all users (it opens the window with the ID and state); removing the service removes it. A service installed by an older version adds it once at its next start.

### v0.3.2
- Web UI, tab «Компьютеры»: every remote-help PC with its state (online since / last seen), public and local IPs, MAC, Windows, agent version, mode and rights, CPU, memory, model, board, video, disks, boot time; a name and a note per PC (also `rd op=name`, shown in `rd list`), and «Забыть». Hardware comes from agents 0.2.2+ on connect.
- Web UI: password change (current password required; other web sessions are signed out; the old `auth.json` is copied to the state directory first). The unit gets `ReadWritePaths=/etc/mcpgw/auth.json` (the rest of `/etc/mcpgw` stays read-only); `deploy/desk-enable.sh` adds it.
- Minimum passphrase length is 10 characters (`mcpgw setup` and the web UI).
- `mcpwin` v0.2.2: sends the hardware summary.

### v0.3.1
- The download is `mcp016desk.exe` (service `mcp016desk`), with the 016.help icon (`winagent/res`: `icon.ps1` draws it, `go run res/gensyso.go` packs it into `rsrc_windows_amd64.syso`).
- `mcpwin` v0.2.1: with the service installed, the window shows the ID and state and controls the service (pause, diagnostics, reconnect); before, it could not read the status. After removing the service the window keeps working instead of closing.

### v0.3.0
- Remote help for Windows PCs: `desk` config, agent page and download, `/agent/*` endpoints, `rd` tool, dynamic `pc-<id>` hosts for `ssh`.
- `mcpwin` v0.2.0: `mcpdesk` mode (console UI, outbound link, proxy, diagnostics, keep-awake, restore points, registry backups, optional service, screenshots and input).
- The gateway builds and runs its tests on Windows too.

### v0.2.4
- `hosts.<alias>.os: "windows"`: for hosts that run `mcpwin`, write-mode `ssh` calls pass `allow_disruptive`, the reason and the backup note to the agent (`ssh -o SetEnv`).
- `winagent/`: `mcpwin` v0.1.0, the Windows agent.

### v0.2.3
- `ssh`: `hosts[]` (aliases, `@group`, `*` in read mode) runs one command or batch on several hosts in parallel; identical results are folded into one block. `hosts.<alias>.group` in the config defines groups. Write mode needs named hosts or a group and writes one log entry per kb node.
- `ssh op=window`: reason and backup note once, then `window=<id>` on write calls (TTL up to 120 min, optional host scope; disruptive commands still need `allow_disruptive`).
- `status op=usage`: calls and bytes per tool and host, largest answers; `in_bytes` is recorded in the audit log.
- `fs op=upload_url`: one-time `PUT /up/<token>` link (trusted networks, up to 256 MiB) for large files; `fs op=import` unpacks a `.tgz` from tmp into the knowledge base (secret check, size limits).

### v0.2.2
- `hosts.<alias>.log_node` in the config: a write-mode `ssh` call without `log_node` writes its log entry to that knowledge-base node.
- Read-mode command lists (`a; b | head`) are passed to the host as they are; the filter after `;` is not applied on the gateway.
- `mcp-ro-shell`: `;` command lists (up to 4 commands, each checked separately); `date -s` / `--set` removed.

### v0.2.1
- Read-mode pipelines the gateway cannot run itself (`cut`, `nl`, `column`, unusual options) are passed to the host unchanged; `mcp-ro-shell` decides.

### v0.2.0
- `status op=audit`: compact one-line events, filters `host`, `tool`, `filter_op`, `errors`, `since`, `grep`; `full=true` for raw JSON.
- `fs`: `patch` and `append_section`.
- `ssh`: `commands[]` batches, `background=true` with `op=job`, gateway-side output filters in read mode, `log_node` for knowledge-base log entries.
- Secret masking in output and audit log.
- Fewer false positives in the disruptive-command check (`iptables -S/-L`, `nft list`, `sysctl` reads, RouterOS `print`).
- `kb op=index`: a long document and its outline are listed once.

### Earlier releases (v1 - v4b)
Sources were restored from the original development history; every release rebuilds to a bit-identical binary.
