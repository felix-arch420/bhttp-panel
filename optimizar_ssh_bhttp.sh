#!/usr/bin/env bash
set -Eeuo pipefail

# Optimiza la negociacion SSH sin cambiar BHP1, BHTTP ni los puertos.
# Hace respaldo, valida sshd_config y revierte si la validacion falla.

if [[ ${EUID} -ne 0 ]]; then
  echo "Ejecuta como root: bash $0"
  exit 1
fi

CFG=/etc/ssh/sshd_config
BACKUP="${CFG}.bhttp-backup-$(date +%Y%m%d-%H%M%S)"
TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT

command -v sshd >/dev/null || { echo "No encuentro sshd."; exit 1; }
[[ -f "$CFG" ]] || { echo "No existe $CFG"; exit 1; }

# Lee la lista real que este sshd admite.
SUPPORTED=$(sshd -T 2>/dev/null | awk 'tolower($1)=="ciphers" {$1=""; sub(/^ /,""); print; exit}')
[[ -n "$SUPPORTED" ]] || { echo "No pude consultar los cifrados admitidos por sshd."; exit 1; }
has_cipher() { [[ " $SUPPORTED " == *" $1 "* ]]; }

# AES-GCM suele ser muy rapido si la CPU tiene aceleracion AES.
# En CPU sin AES-NI se prioriza ChaCha20-Poly1305.
if grep -qm1 -E '(^|[[:space:]])aes([[:space:]]|$)' /proc/cpuinfo && has_cipher aes128-gcm@openssh.com; then
  PRIMARY=aes128-gcm@openssh.com
elif has_cipher chacha20-poly1305@openssh.com; then
  PRIMARY=chacha20-poly1305@openssh.com
elif has_cipher aes128-ctr; then
  PRIMARY=aes128-ctr
else
  echo "No encuentro un cifrado moderno compatible para priorizar. No hice cambios."
  exit 1
fi

# Mantiene alternativas para clientes Android antiguos; nunca desactiva cifrado.
CIPHERS="$PRIMARY"
for c in chacha20-poly1305@openssh.com aes128-gcm@openssh.com aes128-ctr; do
  if has_cipher "$c" && [[ ",$CIPHERS," != *",$c,"* ]]; then CIPHERS+=",$c"; fi
done

cp -a "$CFG" "$BACKUP"
awk -v line="Ciphers $CIPHERS" '
  BEGIN {done=0}
  /^[[:space:]]*#/ {print; next}
  /^[[:space:]]*Ciphers[[:space:]]+/ {if (!done) {print line; done=1}; next}
  {print}
  END {if (!done) print line}
' "$CFG" > "$TMP"
cat "$TMP" > "$CFG"

if ! sshd -t; then
  cp -a "$BACKUP" "$CFG"
  echo "ERROR: sshd rechazó la configuración. Se restauró el respaldo."
  exit 1
fi

if systemctl list-unit-files 2>/dev/null | grep -q '^ssh\.service'; then
  systemctl reload ssh
elif systemctl list-unit-files 2>/dev/null | grep -q '^sshd\.service'; then
  systemctl reload sshd
else
  echo "Configuración validada, pero no detecté el servicio para recargarlo."
  echo "Respaldo: $BACKUP"
  exit 0
fi

echo
echo "Configuración SSH optimizada y recargada."
echo "Cifrado preferido: $PRIMARY"
echo "Lista configurada: $CIPHERS"
echo "Respaldo original: $BACKUP"
echo "Las conexiones SSH ya establecidas no se cortan; el cifrado se negocia al reconectar."
echo "Para verificar: sshd -T | grep '^ciphers '"
