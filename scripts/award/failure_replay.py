"""F7 and F10: what happens when APP01 sends its log again? (docs/engineering/FAILURE_TESTS.md)
F7 makes it repeat the whole day's log; F10 cuts its power (reset without writing anything to disk).
USR01 makes ordinary requests meanwhile. No attack is involved.

usage: uv run python scripts/award/failure_replay.py OUT.json [URL]
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from failure_live import ssh  # isort: skip
from verify_requirements import client, get  # isort: skip

USR = "10.77.20.10"
COUNTED = ("join_overflow", "queue_drop", "replay_overflow", "orphan_app", "received", "late:app")
VISITS = (
    "for i in $(seq {n}); do curl -s -m 5 -o /dev/null -w '%{{http_code}} ' --interface {usr} "
    "--cacert /etc/afw/tls/lab-ca.pem {url}; sleep 2; done"
)
FORGET = (
    "sudo sh -c 'systemctl stop rsyslog; rm -f /var/spool/rsyslog/imfile-state:*; "
    "systemctl start rsyslog'"
)
BOOT_ID = "cat /proc/sys/kernel/random/boot_id"
POWER_CUT = "sudo sh -c 'echo 1 > /proc/sys/kernel/sysrq; echo b > /proc/sysrq-trigger'"
SEEN = """sudo python3 -c "
import json,sqlite3
d=sqlite3.connect('file:/var/lib/afw/afw.sqlite3?mode=ro',uri=True)
q='select body from observations where client_ip=? and observed_at>=?'
r=[json.loads(b)['app_joined'] for (b,) in d.execute(q,('{usr}','{since}'))]
print(len(r),sum(r))" """


def counts(c: httpx.Client) -> dict[str, int]:
    now = get(c, "/api/overview")["telemetry"]["counts"]
    return {k: int(now.get(k, 0)) for k in COUNTED}


def utc() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())


def watch(c: httpx.Client, seconds: float) -> list[dict[str, Any]]:
    """Every second: is the evidence degraded?"""
    out, start = [], time.monotonic()
    while (at := time.monotonic() - start) < seconds:
        out.append({"at_s": round(at, 1), "degraded": get(c, "/api/health")["telemetry_degraded"]})
        time.sleep(1)
    return out


def run(c: httpx.Client, url: str, command: str, seconds: float, visits: int) -> dict[str, Any]:
    before, since, codes, boot = counts(c), utc(), [""], ssh("app01", BOOT_ID)
    lines = int(ssh("app01", "sudo wc -l < /var/log/afw/app-events.log").split()[-1])

    def visit() -> None:
        for _ in range(visits // 10):  # short pieces: ssh() waits at most 60 s
            codes[0] += ssh("usr01", VISITS.format(n=10, usr=USR, url=url))

    people = threading.Thread(target=visit)
    people.start()
    failed: list[Exception] = []

    def act() -> None:
        try:
            ssh("app01", command)
        except (RuntimeError, subprocess.TimeoutExpired) as e:
            if command != POWER_CUT:  # a reset machine ends the connection, or leaves it hanging
                failed.append(e)

    action = threading.Thread(target=act)
    action.start()  # not waited for: the seconds count from here
    samples = watch(c, seconds)
    action.join()
    people.join()
    if failed:
        raise failed[0]
    time.sleep(5)
    after = counts(c)
    restarted = ssh("app01", BOOT_ID) != boot
    recorded, joined = map(int, ssh("ctrl01", SEEN.format(usr=USR, since=since)).split()[-2:])
    return {
        "lines_in_log": lines,
        "app01_restarted": restarted,
        "ordinary_requests": {"sent": len(codes[0].split()), "codes": codes[0].split()},
        "recorded": recorded,
        "recorded_with_application_record": joined,
        "change": {k: after[k] - before[k] for k in COUNTED},
        "degraded_seconds": [s["at_s"] for s in samples if s["degraded"]],
        "samples": len(samples),
    }


def main(out: Path, url: str) -> int:
    with client() as c:
        if get(c, "/api/health")["telemetry_degraded"]:
            print("telemetry is degraded before the test: not started")
            return 2
        f7 = run(c, url, FORGET, 150, 60)
        ch, sent = f7["change"], f7["ordinary_requests"]["sent"]
        bad = f7["degraded_seconds"]
        f7["pass"] = bool(
            ch["late:app"] >= f7["lines_in_log"] * 0.9  # the log really was repeated
            and bad  # the controller said that its evidence was incomplete ...
            and max(bad) <= 120  # ... and recovered by itself
            and ch["join_overflow"] == ch["queue_drop"] == 0
            and sent >= 50
            and f7["recorded"] == sent
        )
        print(json.dumps(f7))
        f10 = run(c, url, POWER_CUT, 180, 10)
        ch = f10["change"]
        f10["pass"] = bool(
            f10["app01_restarted"]
            and f10["recorded"] == f10["ordinary_requests"]["sent"]
            and 1_000 <= ch["late:app"] <= 60_000  # it did repeat its log, but not all of it
            and f10["degraded_seconds"]  # and the controller said so
            and ch["join_overflow"] == ch["queue_drop"] == 0
            and not [s for s in f10["degraded_seconds"] if s > 30]
        )
    result = {"F7_log_repeated": f7, "F10_power_cut": f10}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0 if f7["pass"] and f10["pass"] else 1


if __name__ == "__main__":
    url = sys.argv[2] if len(sys.argv) > 2 else "https://10.77.30.10/cars"
    sys.exit(main(Path(sys.argv[1]).resolve(), url))
