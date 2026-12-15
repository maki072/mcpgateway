#!/bin/bash
# Upgrade mcpgw and turn on remote help (mcpdesk). Run inside the gateway container as root,
# from a directory that holds mcpgw-linux-amd64 and mcpwin-windows-amd64.exe (and, for screen control,
# mcp016view-windows-amd64.exe and mcp016op-windows-amd64.exe).
# Keeps backups and rolls back if the new gateway does not come up.
set -euo pipefail
cd "$(dirname "$0")"
CONF=${CONF:-/etc/mcpgw/config.json}
KEYS=${KEYS:-/etc/mcpgw/keys}
SHARE=${SHARE:-/usr/local/share/mcpgw}
BIN=${BIN:-/usr/local/bin/mcpgw}
ts=$(date +%Y%m%d-%H%M%S)

[ -f mcpgw-linux-amd64 ] && [ -f mcpwin-windows-amd64.exe ] || { echo "binaries missing"; exit 1; }
# the files must be the ones that were built: check them against SHA256SUMS when it sits next to them
if [ -f SHA256SUMS ]; then sha256sum -c --ignore-missing SHA256SUMS || { echo "checksum mismatch"; exit 1; }; fi
cp -a $BIN $BIN.bak-$ts
cp -a $CONF $CONF.bak-$ts
# the exe files are served and pushed to PCs by the gateway: a rollback has to put them back too
bk=/root/desk-enable-$ts; mkdir -p "$bk"
for f in $SHARE/*.exe; do [ -f "$f" ] && cp -a "$f" "$bk"/; done

install -d -m 0755 $SHARE
install -m 0644 mcpwin-windows-amd64.exe $SHARE/mcpwin-windows-amd64.exe
# v0.7.0+: screen control module and the operator app (optional files)
for f in mcp016view-windows-amd64.exe mcp016op-windows-amd64.exe; do
  if [ -f $f ]; then install -m 0644 $f $SHARE/$f; fi
done
for r in ro rw; do
  f=$KEYS/desk_$r
  [ -f "$f" ] || ssh-keygen -q -t ed25519 -N "" -C "mcpgw-desk-$r" -f "$f"
done
chown mcpgw:mcpgw $KEYS/desk_*; chmod 600 $KEYS/desk_ro $KEYS/desk_rw; chmod 644 $KEYS/desk_*.pub

if ! grep -q '"desk"' $CONF; then
  # AGENT_URL: what agents dial when public_url is not reachable from outside as is
  AU="${AGENT_URL:-}" perl -0pi -e '$au = $ENV{AU} ? qq(\n    "agent_url": "$ENV{AU}",) : ""; s/\A\s*\{/{\n  "desk": {$au\n    "binary": "\/usr\/local\/share\/mcpgw\/mcpwin-windows-amd64.exe",\n    "ro_key": "\/etc\/mcpgw\/keys\/desk_ro",\n    "rw_key": "\/etc\/mcpgw\/keys\/desk_rw"\n  },/' $CONF
fi
# v0.7.0+: point the desk block at the screen module and the operator app when they are installed
for kv in view_binary:mcp016view-windows-amd64.exe op_binary:mcp016op-windows-amd64.exe; do
  k=${kv%%:*}; f=${kv#*:}
  if [ -f $SHARE/$f ] && ! grep -q "\"$k\"" $CONF; then
    K="$k" F="$SHARE/$f" perl -0pi -e 's/("desk":\s*\{)/$1\n    "$ENV{K}": "$ENV{F}",/' $CONF
  fi
done

# v0.3.2+: the web UI changes the passphrase in place, so auth.json (only) must be writable for the service
UNIT=${UNIT:-/etc/systemd/system/mcpgw.service}
if [ -f $UNIT ] && ! grep -q 'ReadWritePaths=/etc/mcpgw/auth.json' $UNIT; then
  cp -a $UNIT /root/mcpgw.service.bak-$ts
  sed -i 's|^ReadOnlyPaths=/etc/mcpgw$|ReadWritePaths=/etc/mcpgw/auth.json\nReadOnlyPaths=/etc/mcpgw|' $UNIT
  systemctl daemon-reload
fi

install -m 0755 mcpgw-linux-amd64 $BIN
systemctl restart mcpgw
port=$(grep -o '"listen": *"[^"]*"' $CONF | grep -o '[0-9]*"$' | tr -d '"') || true # no "listen" key: the default port
ok=
for i in $(seq 1 15); do
  sleep 1
  if [ "$(curl -sk -m 3 https://127.0.0.1:${port:-29443}/agent/ping)" = "mcpdesk-ok" ]; then ok=1; break; fi
done
if [ -z "$ok" ]; then
  echo "new gateway did not come up, rolling back"; journalctl -u mcpgw -n 30 --no-pager || true
  # install unlinks the target first: cp onto a running binary fails with "Text file busy"
  install -m 0755 $BIN.bak-$ts $BIN; cp -a $CONF.bak-$ts $CONF
  for f in "$bk"/*.exe; do [ -f "$f" ] && install -m 0644 "$f" $SHARE/; done
  if [ -f /root/mcpgw.service.bak-$ts ]; then cp -a /root/mcpgw.service.bak-$ts $UNIT; systemctl daemon-reload; fi
  systemctl restart mcpgw; exit 1
fi
echo "OK: remote help is on"
echo "backups: $BIN.bak-$ts $CONF.bak-$ts $bk (the previous exe files)"
