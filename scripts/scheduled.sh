#!/bin/bash
# Unattended maintenance, run by the systemd timers in lab/host/automation (see its README).
#
#   scripts/scheduled.sh backup   encrypted controller backup with a restore drill; keeps the newest 14
#   scripts/scheduled.sh geoip    refresh the country database once it is a month old
#
# Both exit non-zero on failure, so `systemctl --failed` and scripts/preflight.sh show it.
set -euo pipefail
cd "$(dirname "$0")/.."

KEEP=14
REFRESH_AFTER_DAYS=32 # the monthly release is out by then; country blocks are refused at 45

case "${1:-}" in
  backup)
    # A folder of its own: pruning must never touch a backup somebody made by hand.
    export AFW_BACKUP_DIR="$HOME/afw-backups/scheduled"
    scripts/backup_controller.sh
    find "$AFW_BACKUP_DIR" -maxdepth 1 -name 'afw-controller-*.tar.zst.gpg' -printf '%f\n' |
      sort -r | tail -n +$((KEEP + 1)) | while read -r old; do
      rm -- "$AFW_BACKUP_DIR/$old"
      echo "pruned $old"
    done
    ;;
  geoip)
    api() {
      curl -fsS -m 15 --cacert "$HOME/.config/afw/pki/lab-ca.pem" \
        -H "Authorization: Bearer $(cat "$HOME/.config/afw/api/dashboard.token")" "https://10.77.50.10:8080$1"
    }
    age=$(api /api/geo/status | python3 -I -c 'import json, sys; print(json.load(sys.stdin).get("age_days", 999))')
    if [ "$age" -lt "$REFRESH_AFTER_DAYS" ]; then
      echo "country database is $age days old, nothing to do"
      exit 0
    fi
    # The refresh restarts the controller, so never do it in the middle of a demo.
    mode=$(api /api/health | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["mode"])')
    demo=$(python3 scripts/_demo_state.py state "$HOME/.config/afw/demo/state.json")
    case "$mode/$demo" in
      monitor/idle | monitor/done | monitor/aborted | monitor/error) scripts/refresh_geoip.sh ;;
      *) echo "postponed to tomorrow: mode is $mode, demo is $demo" ;;
    esac
    ;;
  *)
    echo "usage: $0 backup|geoip" >&2
    exit 2
    ;;
esac
