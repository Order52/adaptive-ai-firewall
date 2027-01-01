#!/usr/bin/env bash
# Demo-day preflight: read-only. Run before presenting; exit 0 only if every check passes.
# Each failure prints the command that fixes it (see docs/FINAL_DEMO.md, "Demo-day checklist").
# Usage: scripts/preflight.sh          (run from the lab host; needs ~/.config/afw)
set -uo pipefail
cd "$(dirname "$0")/.."

API="${AFW_API:-https://10.77.50.10:8080}"
CA="${AFW_CA:-$HOME/.config/afw/pki/lab-ca.pem}"
TOKEN_FILE="${AFW_TOKEN_FILE:-$HOME/.config/afw/api/dashboard.token}"
fail=0
ok()  { echo "  ok    $1"; }
bad() { echo "  FAIL  $1"; echo "        fix: $2"; fail=1; }
get() { curl -s -m 15 --cacert "$CA" -H "Authorization: Bearer $(cat "$TOKEN_FILE")" "$API$1"; }

nodes="$(timeout 90 uv run afw lab status 2>/dev/null)"
stopped="$(awk '$2 != "?" && $3 != "started" {print $1}' <<<"$nodes" | xargs)"
if [[ -z "$nodes" ]]; then bad "cannot read lab nodes" "systemctl status gns3server"
elif [[ -n "$stopped" ]]; then bad "nodes not started: $stopped" "uv run afw lab start <name>, then wait about 2 minutes"
else ok "all lab nodes started"; fi

if get /api/readyz | grep -q '"ready":true'; then ok "controller ready"
else bad "controller not ready" "wait 2 minutes after boot; then check /api/health"; fi

# health + geo: parsed by python so a missing or malformed answer counts as a failure
state="$( { get /api/health; echo; get /api/geo/status; } | python3 -I -c '
import json, sys
h, g = (json.loads(line) for line in sys.stdin.read().splitlines() if line.strip())
b = h["backends"]
problems = []
def p(msg, fix): problems.append(msg + "|" + fix)
if h["mode"] != "monitor": p("mode is " + h["mode"] + ", not monitor", "dashboard: Back to monitor")
if h["telemetry_degraded"]: p("telemetry degraded (a sensor is silent)", "check that every VM is started")
if not all(x["reachable"] for x in b): p("an enforcement device is unreachable", "check FW01 and WAF01")
if any(x.get(k) for x in b for k in ("blocked_sources", "waf_denied_sources", "rate_limited", "login_controls",
                                     "geo_inbound", "geo_outbound")):
    p("a block, limit or country rule is still in force", "dashboard: revoke it, or wait for expiry")
if not g.get("loaded") or g.get("stale"): p("GeoIP database stale: country blocks are refused", "scripts/refresh_geoip.sh")
elif g["age_days"] >= 40: print("WARN|GeoIP goes stale in %d days|scripts/refresh_geoip.sh" % (46 - g["age_days"]))
for x in problems: print("FAIL|" + x)
print("DONE")
' 2>/dev/null )"
if ! grep -q '^DONE$' <<<"$state"; then
  bad "cannot read controller health" "check the controller and the dashboard token"
else
  while IFS='|' read -r level msg fix; do
    case "$level" in
      FAIL) bad "$msg" "$fix" ;;
      WARN) echo "  warn  $msg ($fix)" ;;
    esac
  done <<<"$state"
  grep -q '^FAIL' <<<"$state" || ok "monitor mode, sensors fresh, nothing blocked, GeoIP fresh"
fi

if get /api/audit/verify | grep -q '"ok":true'; then ok "audit log intact (hash chain verified)"
else bad "audit log was altered, or cannot be verified" "GET /api/audit/verify names the first bad row; compare with a backup"; fi

# Any of these expiring cuts a device or sensor off without warning; the controller watches only its own.
soon=""
for c in "$(dirname "$CA")"/*.pem; do
  openssl x509 -checkend $((30 * 86400)) -noout -in "$c" >/dev/null 2>&1 || soon+=" $(basename "$c" .pem)"
done
if [[ -n "$soon" ]]; then bad "certificate expires within 30 days:$soon" "docs/runbooks/credential-rotation.md"
else ok "all lab certificates valid for 30 days or more"; fi

soon="$(get /api/metrics | sed -n 's/^afw_api_token_days_left{token="\([^"]*\)"} \(-\{0,1\}[0-9]*\)$/\1 \2/p' | awk '$2 < 14 {print $1}' | xargs)"
if [[ -n "$soon" ]]; then echo "  warn  API token expires within 14 days, or has expired: $soon (docs/runbooks/credential-rotation.md)"; fi

failed="$(systemctl list-units --failed --plain --no-legend 'afw-*' | awk '{print $1}' | xargs)"
if [[ -n "$failed" ]]; then bad "unattended job failed: $failed" "journalctl -u ${failed%% *}"
elif ! systemctl is-enabled -q afw-lab.service 2>/dev/null; then
  echo "  warn  auto-start and timers not installed (sudo bash lab/host/automation/install.sh)"
else ok "auto-start and scheduled jobs healthy"; fi

if [[ -d /etc/needrestart/conf.d && ! -e /etc/needrestart/conf.d/50-afw-lab.conf ]]; then
  echo "  warn  an automatic update can restart GNS3 and cut the power to every VM (sudo bash lab/host/automation/install.sh)"
fi

verify="$(timeout 240 uv run afw lab verify 2>&1 | grep 'checks passed' | tail -1)"
if [[ "$verify" =~ ^([0-9]+)/([0-9]+)\ checks\ passed && "${BASH_REMATCH[1]}" == "${BASH_REMATCH[2]}" ]]; then
  ok "isolation and reachability: $verify"
else
  bad "isolation and reachability: ${verify:-no result}" "uv run afw lab verify"
fi

if (( fail )); then echo "NOT READY"; else echo "READY TO PRESENT"; fi
exit "$fail"
