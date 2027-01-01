#!/usr/bin/env bash
# Install (or remove) lab auto-start and the maintenance timers. Idempotent.
#   sudo bash lab/host/automation/install.sh            install and enable
#   sudo bash lab/host/automation/install.sh --remove   undo; backups are kept
set -euo pipefail
[[ ${EUID} -eq 0 ]] || { echo "Run as root: sudo bash $0" >&2; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
LAB_USER="${LAB_USER:-$(stat -c %U "$REPO")}"
UVDIR="$(getent passwd "$LAB_USER" | cut -d: -f6)/.local/bin"
DEST=/etc/systemd/system
NEEDRESTART=/etc/needrestart/conf.d/50-afw-lab.conf
UNITS=(afw-lab.service afw-scheduled-backup.timer afw-scheduled-geoip.timer)

if [[ "${1:-}" == "--remove" ]]; then
  systemctl disable --now "${UNITS[@]}" 2>/dev/null || true
  for u in "${UNITS[@]}" afw-scheduled@.service; do rm -f "$DEST/$u"; done
  rm -f "$NEEDRESTART"
  systemctl daemon-reload
  echo "removed"
  exit 0
fi

[[ -x "$UVDIR/uv" ]] || { echo "uv not found in $UVDIR" >&2; exit 1; }
for f in afw-lab.service afw-scheduled@.service; do
  sed -e "s|@USER@|$LAB_USER|g" -e "s|@REPO@|$REPO|g" -e "s|@UVDIR@|$UVDIR|g" "$HERE/$f.in" >"$DEST/$f"
done
install -m 0644 "$HERE"/*.timer "$DEST/"
# Automatic updates must not restart the lab (see the file for why).
if [[ -d "$(dirname "$NEEDRESTART")" ]]; then install -m 0644 "$HERE/needrestart-afw-lab.conf" "$NEEDRESTART"; fi
systemd-analyze verify "$DEST/afw-lab.service" "$DEST/afw-scheduled-backup.timer" "$DEST/afw-scheduled-geoip.timer"
systemctl daemon-reload
systemctl enable --now "${UNITS[@]}"
systemctl list-timers 'afw-*' --no-pager
