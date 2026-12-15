#!/bin/bash
# Rollback test for desk-enable.sh: the new gateway does not answer, so everything must come back, also while the
# old binary is running (cp onto a running binary fails with "Text file busy"). Needs Linux; touches nothing outside a temp dir
# (the unit-file and exe backups go to /root, as in the script).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d); trap 'kill $(cat $t/pid $t/pids 2>/dev/null) 2>/dev/null || true; rm -rf "$t"' EXIT
mkdir -p $t/bin $t/share $t/keys $t/work $t/etc
# fakes: the gateway never answers; nothing is restarted for real
# a restart starts the (new) gateway binary, which then runs: this is what makes cp onto it fail
printf '#!/bin/sh\nif [ "$1" = restart ]; then "$BIN" 300 >/dev/null 2>&1 & echo $! >> "%s/pids"; fi\nexit 0\n' "$t" > $t/bin/systemctl; chmod +x $t/bin/systemctl
for c in journalctl chown sleep; do printf '#!/bin/sh\nexit 0\n' > $t/bin/$c; chmod +x $t/bin/$c; done
printf '#!/bin/sh\necho no-answer\n' > $t/bin/curl; chmod +x $t/bin/curl
# the old gateway is a program that is running right now
cp /bin/sleep $t/mcpgw; "$t/mcpgw" 300 & echo $! > $t/pid
echo '{"listen": ":29443", "desk": {"binary": "x"}}' > $t/etc/config.json
echo OLD-EXE > $t/share/mcpwin-windows-amd64.exe; echo OLD-VIEW > $t/share/mcp016view-windows-amd64.exe
: > $t/keys/desk_ro; : > $t/keys/desk_rw; : > $t/keys/desk_ro.pub; : > $t/keys/desk_rw.pub
cp "$here/desk-enable.sh" $t/work/
cp /bin/sleep $t/work/mcpgw-linux-amd64; echo NEW-EXE > $t/work/mcpwin-windows-amd64.exe; echo NEW-VIEW > $t/work/mcp016view-windows-amd64.exe
old_gw=$(sha256sum < $t/mcpgw)
rc=0
export BIN=$t/mcpgw
PATH=$t/bin:$PATH CONF=$t/etc/config.json KEYS=$t/keys SHARE=$t/share BIN=$t/mcpgw UNIT=$t/none.service \
  bash $t/work/desk-enable.sh > $t/out 2>&1 || rc=$?
fail() { echo "FAIL: $1"; cat $t/out; exit 1; }
[ "$rc" = 1 ] || fail "expected exit 1, got $rc"
grep -q "rolling back" $t/out || fail "no rollback"
[ "$(sha256sum < $t/mcpgw)" = "$old_gw" ] || fail "old gateway binary not restored"
[ "$(cat $t/share/mcpwin-windows-amd64.exe)" = OLD-EXE ] || fail "mcpwin exe not restored"
[ "$(cat $t/share/mcp016view-windows-amd64.exe)" = OLD-VIEW ] || fail "view exe not restored"
grep -q '"listen"' $t/etc/config.json || fail "config not restored"
echo "OK: rollback restored the gateway, the config and the exe files"
rm -rf /root/desk-enable-* 2>/dev/null || true
