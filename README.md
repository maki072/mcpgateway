# mcpgateway

A self-hosted [MCP](https://modelcontextprotocol.io) gateway for managing a home lab and a few remote servers from an AI assistant. One static Go binary, one SQLite file, no external services.

The gateway gives the assistant five tools, a searchable knowledge base about your infrastructure, and a guarded way to run commands over SSH.

## Features

- **Knowledge base (`kb`, `fs`)** – Markdown cards in SQLite with full-text search (FTS5), version history, trash and verified snapshots. Long notes can be read by section; edits can be applied as small patches instead of rewriting a whole card.
- **SSH (`ssh`)** – runs commands on registered hosts in two modes:
  - `read` – inspection only; uses a read-only key restricted on the host by `mcp-ro-shell`;
  - `write` – requires a reason and a backup note, is checked for disruptive commands and is written to the audit log.

  Supports command batches, background jobs, and gateway-side `grep | head | tail | wc | sort | uniq` filtering to keep output small.
- **Network (`net`)** – network-device commands (for example RouterOS `print`).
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
| `deploy/` | systemd units, nftables rules, LXC install script, certificate renewal scripts, `mcp-ro-shell`, `config.example.json` |

## Build

Go 1.24, no CGO. The build is reproducible: the same sources and flags give a bit-identical binary.

```
cd src
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -buildvcs=false -trimpath -ldflags="-s -w" -o ../bin/mcpgw-linux-amd64 .
sha256sum ../bin/mcpgw-linux-amd64
```

Expected SHA-256 for v0.2.4:
`02b13c4d06b9b1c5a789dfb934568e1e2df68ac0126c499399a576979e2ecaf4`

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
- **Read key** – the command text is parsed with PowerShell's own parser and every command in it must be on the read-only list: `Get-*` from modules that ship with Windows, filters and formatters, and a fixed set of native tools with read-only arguments (`ipconfig /all`, `sc query`, `wevtutil qe`, `netsh ... show`, `reg query`, ...). Redirection, method calls outside a short list, .NET types, `&` with a computed name, functions and property assignment are refused. The process also runs with a token that has no privileges (no shutdown, debug, backup or take-ownership).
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

## Changelog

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
