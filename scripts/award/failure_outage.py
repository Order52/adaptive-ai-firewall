"""F9 (docs/engineering/FAILURE_TESTS.md): CTRL01 is down, ordinary requests go on, and then WAF01
loses power before CTRL01 is back. How many requests does the controller never hear of?
No attack is involved: USR01 asks for one public page.

usage: uv run python scripts/award/failure_outage.py OUT.json
"""

from __future__ import annotations

import contextlib
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from failure_live import ssh, wait_ready  # isort: skip
from failure_replay import BOOT_ID, POWER_CUT, SEEN, USR, counts, utc  # isort: skip
from verify_requirements import client, get  # isort: skip

REQUESTS = 3000
MAY_LOSE = 700  # 500 lines in memory, and two intervals of 100 for the saved positions
VISIT = (
    f"curl -sk -Z --parallel-max 4 -m 50 -o /dev/null -w '%{{http_code}}\\n' --interface {USR} "
    f"'https://10.77.30.10/cars#[1-{REQUESTS // 3}]' | sort | uniq -c"
)


JOURNAL = "sudo journalctl -b -u rsyslog --no-pager"
QUEUE = (
    "sudo sh -c 'ls -l /var/spool/rsyslog | grep fwd; "
    "grep -h iQueueSize /var/spool/rsyslog/*.qi; true'"
)


def main(out: Path) -> int:
    with client() as c:
        if get(c, "/api/health")["telemetry_degraded"]:
            print("evidence is degraded before the test: not started")
            return 2
    boot, since, sent = ssh("waf01", BOOT_ID), utc(), 0
    ssh("ctrl01", "sudo systemctl stop afw-controller")
    try:
        for _ in range(3):
            for line in ssh("usr01", VISIT).splitlines():
                number, code = line.split()
                sent += int(number) if code == "200" else 0
        time.sleep(20)  # the sensors write files to disk within about 10 s
        before = ssh("waf01", QUEUE).splitlines()
        with contextlib.suppress(RuntimeError, subprocess.TimeoutExpired):
            ssh("waf01", POWER_CUT)  # a reset machine ends the connection
        time.sleep(25)
        restarted = ssh("waf01", BOOT_ID) != boot
        after = ssh("waf01", QUEUE).splitlines()
        resent = [x for x in ssh("waf01", JOURNAL).splitlines() if "is sent again" in x]
    finally:
        ssh("ctrl01", "sudo systemctl start afw-controller")
    ready = wait_ready()
    time.sleep(20)
    recorded = int(ssh("ctrl01", SEEN.format(usr=USR, since=since)).split()[-2])
    with client() as c:
        change, healthy = counts(c), not get(c, "/api/health")["telemetry_degraded"]
    result = {
        "answered_by_the_site": sent,
        "recorded": recorded,
        "lost": sent - recorded,
        "waf01_restarted": restarted,
        "controller_ready_s": ready,
        "evidence_healthy": healthy,
        "controller_counts": change,
        "log_sent_again": [x.split("]: ", 1)[-1] for x in resent],
        "waiting_files_before_the_cut": before,
        "waiting_files_after_the_cut": after,
    }
    result["pass"] = bool(
        sent >= REQUESTS * 0.95 and restarted and healthy and resent and sent - recorded <= MAY_LOSE
    )
    out.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0 if result["pass"] else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]).resolve()))
