#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "Ejecuta como root: bash install.sh" >&2
  exit 1
fi

SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
DEST="/opt/bhttp-ultra"
UNIT="/etc/systemd/system/bhttp-ultra.service"

command -v go >/dev/null 2>&1 || {
  echo "No se encontró Go. Instala Go 1.22+ y vuelve a ejecutar." >&2
  exit 1
}

if ss -lnt 2>/dev/null | grep -qE 'LISTEN[[:space:]].*:80[[:space:]]'; then
  echo "AVISO: ya hay un proceso escuchando en TCP/80. No se detendrá automáticamente." >&2
  echo "Identifícalo con: ss -lntp | grep ':80'" >&2
  exit 1
fi

install -d -m 0755 "$DEST"
install -m 0644 "$SRC_DIR/main.go" "$DEST/main.go"
install -m 0644 "$SRC_DIR/go.mod" "$DEST/go.mod"

cd "$DEST"
go build -trimpath -ldflags='-s -w' -o "$DEST/bhttp-ultra" .
install -m 0644 "$SRC_DIR/bhttp-ultra.service" "$UNIT"
systemctl daemon-reload
systemctl enable bhttp-ultra
systemctl restart bhttp-ultra
sleep 1
systemctl --no-pager --full status bhttp-ultra || true

echo
echo "Instalación terminada. Verifica con: ss -lntp | grep ':80'"
echo "Logs: journalctl -u bhttp-ultra -f"
