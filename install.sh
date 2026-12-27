#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Ejecuta como root: bash install.sh" >&2
  exit 1
fi

BASE="$(cd "$(dirname "$0")" && pwd)"
BIN="$BASE/bhttp-ultra"
if [[ ! -x "$BIN" ]]; then
  echo "No encuentro el binario ejecutable: $BIN" >&2
  exit 1
fi

systemctl stop bhttp-ultra 2>/dev/null || true
install -d -m 0755 /opt/bhttp-ultra
install -m 0755 "$BIN" /opt/bhttp-ultra/bhttp-ultra

cat > /etc/systemd/system/bhttp-ultra.service <<'UNIT'
[Unit]
Description=BHTTP Ultra BHP1 Fast Relay
After=network-online.target ssh.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/opt/bhttp-ultra/bhttp-ultra --host 0.0.0.0 --port 80 --backend-host 127.0.0.1 --backend-port 22 --max-sessions 256 --session-idle 120 --longpoll 0.5 --log-level 1
Restart=on-failure
RestartSec=1
LimitNOFILE=65535
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now bhttp-ultra
sleep 1
systemctl --no-pager --full status bhttp-ultra
