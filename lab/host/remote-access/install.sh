#!/usr/bin/env bash
# Open the lab's web pages to named computers on the private Tailscale network. Idempotent.
#   sudo bash lab/host/remote-access/install.sh --allow 100.x.y.z[,100.x.y.z]
#   sudo bash lab/host/remote-access/install.sh --remove
#   AFW_UNITS_ONLY=DIR bash install.sh --allow ...      write the unit files to DIR and stop (tests)
# Every listener is bound to tailscale0 and accepts only the addresses given here; see
# docs/REMOTE_ACCESS.md.
set -euo pipefail
[[ ${EUID} -eq 0 || -n "${AFW_UNITS_ONLY:-}" ]] || { echo "Run as root: sudo bash $0" >&2; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
LAB_USER="${LAB_USER:-$(stat -c %U "$HERE")}"
LAB_HOME="$(getent passwd "$LAB_USER" | cut -d: -f6)"
DEST=/etc/systemd/system
IFACE=tailscale0

# name | port people open | where it goes (the ports are those of the SSH tunnel in TEAM_HANDOFF.md)
SITES=(
  "dashboard|18080|10.77.50.10:8080"
  "gns3|13080|127.0.0.1:3080"
  "opnsense|18443|10.77.50.1:443"
  "usr01-desktop|16901|127.0.0.1:16901"
  "desk01-desktop|16902|127.0.0.1:16902"
)
RENTAL_PORT=18444   # reached through USR01, so it has its own unit below
DESKTOPS=("usr01|USR01|16901" "desk01|DESK01|16902")

remove_sockets() {
  local u
  for u in "$DEST"/afw-remote-*.socket; do
    [[ -e "$u" ]] && systemctl disable --now "$(basename "$u")" 2>/dev/null || true
  done
  systemctl stop 'afw-remote-*.service' 2>/dev/null || true
  rm -f "$DEST"/afw-remote-*.socket "$DEST"/afw-remote-*.service
}

if [[ "${1:-}" == "--remove" ]]; then
  remove_sockets
  systemctl daemon-reload
  echo "removed: the pages are reachable only through the SSH tunnel again"
  exit 0
fi

[[ "${1:-}" == "--allow" && -n "${2:-}" ]] || { echo "usage: $0 --allow ADDRESS[,ADDRESS] | --remove" >&2; exit 2; }
# One address per computer, and only Tailscale's own range: a network or 0.0.0.0/0 is a mistake here.
ALLOW="$(python3 - "$2" <<'PY'
import ipaddress, sys
out = []
for item in sys.argv[1].split(","):
    try:
        ip = ipaddress.IPv4Address(item.strip())
    except ValueError:
        sys.exit(f"not a single IPv4 address: {item!r}")
    if ip not in ipaddress.ip_network("100.64.0.0/10"):
        sys.exit(f"not a Tailscale address: {ip}")
    out.append(str(ip))
print(" ".join(sorted(set(out))))
PY
)"
LISTEN="${AFW_LISTEN:-$(tailscale ip -4)}"
# Written and checked here first, so that a mistake leaves the working pages as they are.
STAGE="${AFW_UNITS_ONLY:-$(mktemp -d)}"
[[ -n "${AFW_UNITS_ONLY:-}" ]] || trap 'rm -rf "$STAGE"' EXIT

socket_unit() {  # name port extra
  cat >"$STAGE/afw-remote-$1.socket" <<EOF
[Unit]
Description=AFW $1 page for named Tailscale computers

[Socket]
ListenStream=$LISTEN:$2
BindToDevice=$IFACE
FreeBind=yes
IPAddressDeny=any
IPAddressAllow=$ALLOW
$3

[Install]
# Not sockets.target: the interface appears late in the boot, and again when Tailscale is updated.
WantedBy=sys-subsystem-net-devices-$IFACE.device
EOF
}
HARDEN="NoNewPrivileges=yes
ProtectSystem=strict
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_INET AF_UNIX"

SOCKETS=()
for s in "${SITES[@]}"; do
  IFS='|' read -r name port target <<<"$s"
  socket_unit "$name" "$port" ""
  cat >"$STAGE/afw-remote-$name.service" <<EOF
[Unit]
Description=AFW $name page: pass connections on to $target
Requires=afw-remote-$name.socket
After=afw-remote-$name.socket

[Service]
Type=notify
ExecStart=/usr/lib/systemd/systemd-socket-proxyd --connections-max=128 --exit-idle-time=10min $target
DynamicUser=yes
CapabilityBoundingSet=
ProtectHome=yes
$HARDEN
EOF
  SOCKETS+=("afw-remote-$name.socket")
done

# The protected site, as a customer on USR01 sees it. One SSH hop per connection, so nothing runs and
# no traffic reaches the lab unless someone opens the page.
socket_unit rental "$RENTAL_PORT" "Accept=yes
MaxConnections=32"
cat >"$STAGE/afw-remote-rental@.service" <<EOF
[Unit]
Description=AFW rental site through USR01
CollectMode=inactive-or-failed

[Service]
User=$LAB_USER
ExecStart=/usr/bin/ssh -F $LAB_HOME/.config/afw/ssh_config -o BatchMode=yes -W 10.77.30.10:443 usr01
StandardInput=socket
StandardOutput=socket
StandardError=journal
ProtectHome=read-only
$HARDEN
EOF
SOCKETS+=(afw-remote-rental.socket)

DESKTOP_UNITS=()
for d in "${DESKTOPS[@]}"; do
  IFS='|' read -r name node web <<<"$d"
  cat >"$STAGE/afw-novnc-$name.service" <<EOF
[Unit]
Description=$node desktop as a web page (loopback only)
After=network.target gns3server.service

[Service]
ExecStart=$HERE/afw-novnc.sh $node $web $LISTEN
Restart=on-failure
RestartSec=10
User=$LAB_USER

[Install]
WantedBy=multi-user.target
EOF
  DESKTOP_UNITS+=("afw-novnc-$name.service")
done

if [[ -n "${AFW_UNITS_ONLY:-}" ]]; then echo "units written to $STAGE"; exit 0; fi

# --recursive-errors: without it a misspelt or ignored line (IPAddressDeny=...) is only a warning,
# and the port would be open to the whole Tailscale network.
systemd-analyze verify --recursive-errors=yes "${SOCKETS[@]/#/$STAGE/}" "${DESKTOP_UNITS[@]/#/$STAGE/}"

remove_sockets
install -m 0644 "$STAGE"/afw-* "$DEST/"
systemctl daemon-reload
systemctl enable "${DESKTOP_UNITS[@]}" "${SOCKETS[@]}"
systemctl restart "${DESKTOP_UNITS[@]}" "${SOCKETS[@]}"
for u in "${SOCKETS[@]}"; do  # what systemd really loaded, not what was written
  deny="$(systemctl show -P IPAddressDeny "$u")"
  if [[ " $deny " != *" 0.0.0.0/0 "* ]]; then
    remove_sockets; systemctl daemon-reload
    echo "$u is not locked to the named computers (deny: '$deny'); everything was closed again" >&2
    exit 1
  fi
done
echo "allowed: $ALLOW"
for s in "${SITES[@]}"; do IFS='|' read -r name port _ <<<"$s"; echo "  $name: port $port"; done
echo "  rental: port $RENTAL_PORT"
