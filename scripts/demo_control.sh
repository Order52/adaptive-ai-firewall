#!/bin/bash
# Forced SSH command for the dashboard's "live demo attack" trigger (ADR-046).
#
# Installed on THIS host's authorized_keys as (one line, see docs/engineering/ADR-046.md
# for the exact setup procedure):
#   command="/home/gns3/uot/ai-adaptive-firewall/scripts/demo_control.sh",restrict,no-pty,\
#   no-X11-forwarding,no-agent-forwarding,no-port-forwarding ssh-ed25519 AAAA... ctrl01-demo-trigger
#
# sshd puts whatever the client (the controller, via afw.demo.trigger) asked for into
# $SSH_ORIGINAL_COMMAND, but the "command=" above means THIS script is the only thing that
# key can ever run, whatever that variable contains — it is read, never executed. Only three
# words are understood; anything else is refused. This key cannot reach anything else on this
# host, even if it is stolen from the controller.
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE_DIR="$HOME/.config/afw/demo"
STATE_FILE="$STATE_DIR/state.json"
PY="$REPO/scripts/_demo_state.py"
mkdir -p "$STATE_DIR"

# Independent allow-list (also enforced in afw.config.DemoConfig.scenarios and again inside
# demo_attack.sh): three separate places have to agree before any tool ever runs on ATK01.
ALLOWED=(web-sqli-probe net-portscan net-ssh-guessing web-content-discovery web-bruteforce-login
  web-xss-probe web-path-traversal web-command-injection web-credential-spraying web-distributed-guessing web-catalog-scraping)
is_allowed() {
  local s
  for s in "${ALLOWED[@]}"; do [ "$s" = "$1" ] && return 0; done
  return 1
}

cmd="${SSH_ORIGINAL_COMMAND:-}"
verb="${cmd%% *}"
arg=""
[ "$cmd" != "$verb" ] && arg="${cmd#* }"

case "$verb" in
  status)
    python3 "$PY" read "$STATE_FILE"
    ;;
  abort)
    run_id=$(python3 -c "
import json
try:
    print(json.load(open('$STATE_FILE')).get('run_id') or '')
except Exception:
    print('')
")
    # `scenario abort` exits 0 even when it could not stop ATK01, so require its confirmation.
    # No run_id means no run has begun, so no attack tool has been started.
    stopped=yes
    if [ -n "$run_id" ]; then
      out=$(cd "$REPO" && uv run --offline afw scenario abort "$run_id" "aborted via dashboard" 2>&1) || stopped=no
      case "$out" in
        *"ATK01 stopped"* | *"ATK01 was not running"*) ;;
        *) stopped=no ;;
      esac
    fi
    # The kill switch above powered ATK01 off and the runner is now orphaned: stop it (otherwise it
    # would keep going and overwrite this state with "capturing"/"done" minutes later), and boot
    # ATK01 again in the background so the next dashboard attack finds an idle, running attacker.
    pkill -f "scripts/demo_attack.sh" 2>/dev/null || true
    (cd "$REPO" && setsid nohup uv run --offline afw lab start ATK01 >/dev/null 2>&1 </dev/null &)
    rid_json=$(python3 "$PY" escape "$run_id")
    if [ "$stopped" != yes ]; then
      msg="abort failed: ATK01 was not confirmed stopped; stop it by hand (run $run_id)"
      python3 "$PY" write "$STATE_FILE" \
        "{\"state\": \"error\", \"run_id\": $rid_json, \"error\": $(python3 "$PY" escape "$msg")}"
      python3 "$PY" read "$STATE_FILE"
      printf '%s\n%s\n' "$msg" "$out" >&2
      exit 1
    fi
    python3 "$PY" write "$STATE_FILE" "{\"state\": \"aborted\", \"run_id\": $rid_json}"
    python3 "$PY" read "$STATE_FILE"
    ;;
  start)
    scenario="$arg"
    if ! is_allowed "$scenario"; then
      msg=$(python3 "$PY" escape "scenario not allowed for the demo trigger: $scenario")
      echo "{\"state\": \"error\", \"error\": $msg}"
      exit 0
    fi
    # one start at a time: the state check and the "starting" write must not interleave
    exec 9>"$STATE_DIR/start.lock"
    if ! flock -w 10 9; then
      echo '{"state": "error", "error": "another demo start is in progress"}'
      exit 0
    fi
    cur=$(python3 "$PY" state "$STATE_FILE")
    case "$cur" in
      idle|done|aborted|error) ;;
      *)
        msg=$(python3 "$PY" escape "a demo run is already $cur")
        echo "{\"state\": \"error\", \"error\": $msg}"
        exit 0
        ;;
    esac
    scn_json=$(python3 "$PY" escape "$scenario")
    started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    started_json=$(python3 "$PY" escape "$started")
    python3 "$PY" write "$STATE_FILE" \
      "{\"state\": \"starting\", \"scenario\": $scn_json, \"started_at\": $started_json}"
    setsid nohup "$REPO/scripts/demo_attack.sh" "$scenario" \
      >"$STATE_DIR/last_run.log" 2>&1 </dev/null 9>&- &
    disown
    python3 "$PY" read "$STATE_FILE"
    ;;
  *)
    echo '{"state": "error", "error": "unknown demo command"}'
    ;;
esac
