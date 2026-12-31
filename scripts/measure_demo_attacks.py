"""Run dashboard demo attacks one at a time and record what the controller really did about each.

For every scenario: first request, highest score, evidence, the first restriction that was *applied*
(not merely proposed), whether anyone legitimate was restricted, and whether a real user could still
log in meanwhile. Runs in auto mode (what the demo uses) and always restores monitor mode.

usage: uv run python scripts/measure_demo_attacks.py OUT.json SCENARIO [SCENARIO ...]

These are single runs with purpose=demo: they show the mechanism works, they are not scorecard
evidence. The benign tail is cut to 20 s because nothing here reads the captured dataset.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx
from verify_requirements import ATTACK_NET, ROOT, USER_NET, client, get, policies, post

SSH = ["ssh", "-F", str(Path.home() / ".config/afw/ssh_config"), "-o", "ConnectTimeout=8"]
EVENTS_MAX = 1000  # the API's page limit
RESTRICTS = {"source_block", "rate_limit", "login_control"}
LOGIN = (
    "curl -sk -m 8 -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' "
    """-d '{"username":"user1","password":"pw-1"}' https://10.77.30.10/login"""
)


def ts(x: str) -> datetime:
    return datetime.fromisoformat(x)


def control(command: str) -> dict[str, Any]:
    """The host side of the dashboard button, called the way the controller calls it."""
    r = subprocess.run(  # noqa: S603
        [str(ROOT / "scripts/demo_control.sh")],
        env={**os.environ, "SSH_ORIGINAL_COMMAND": command, "AFW_DEMO_TAIL_S": "20"},
        capture_output=True,
        text=True,
        timeout=60,
    )
    return json.loads(r.stdout)  # type: ignore[no-any-return]


def applied_at(p: dict[str, Any]) -> datetime | None:
    return next((ts(h["at"]) for h in p.get("history", []) if h["to_state"] == "enforced"), None)


def request_times(c: httpx.Client, ip: str, since: float) -> list[datetime]:
    times = [ts(e["observed_at"]) for e in get(c, "/api/events", source=ip, limit=EVENTS_MAX)]
    return [t for t in times if t.timestamp() >= since]


def measure(c: httpx.Client, scenario: str) -> dict[str, Any]:
    began = time.time()
    reply = control(f"start {scenario}")
    if reply["state"] == "error":
        raise RuntimeError(f"{scenario}: {reply['error']}")
    logins: list[str] = []
    seen: dict[str, dict[str, Any]] = {}
    first: dict[str, datetime] = {}
    while True:
        for a in get(c, "/api/assessments", limit=300):
            if ts(a["assessed_at"]).timestamp() >= began:
                seen[a["assessment_id"]] = a
        # Read the first request while the attack is young: the API returns the newest 1000 only.
        for ip in {a["source_ip"] for a in seen.values()} - first.keys():
            if ip.startswith(ATTACK_NET) and (times := request_times(c, ip, began)):
                first[ip] = min(times)
        state = control("status")
        if state["state"] == "running" and len(logins) < 40:
            r = subprocess.run([*SSH, "usr01", LOGIN], capture_output=True, text=True, timeout=30)  # noqa: S603
            logins.append(r.stdout.strip())
        if state["state"] in ("done", "error", "aborted"):
            break
        time.sleep(3 if state["state"] == "running" else 10)

    mine = [p for p in policies(c) if ts(p["created_at"]).timestamp() >= began]
    acts = [
        (str(p["intent"]["target"].get("source_ip", "")), p, applied_at(p))
        for p in mine
        if p["intent"]["kind"] in RESTRICTS
    ]
    sources: dict[str, dict[str, Any]] = {}
    for a in sorted(seen.values(), key=lambda a: a["assessed_at"]):
        ip = a["source_ip"]
        if not ip.startswith(ATTACK_NET):
            continue
        s = sources.setdefault(ip, {"peak_score": 0.0, "evidence": []})
        s["peak_score"] = max(s["peak_score"], a["score"])
        s["evidence"] = sorted({*s["evidence"], *(e["code"] for e in a["evidence"])})
    for ip, p, at in acts:
        if ip.startswith(ATTACK_NET):
            s = sources.setdefault(ip, {"peak_score": 0.0, "evidence": []})
            s.setdefault("proposed", []).append(p["intent"]["kind"])
            if at is not None:
                s.setdefault("applied", []).append((p["intent"]["kind"], at.isoformat()))
    for ip, s in sources.items():
        n = len(request_times(c, ip, began))
        s["requests"] = n if n < EVENTS_MAX else f"{EVENTS_MAX} or more"
        if ip in first and s.get("applied"):
            s["seconds_to_first_restriction"] = round(
                (min(ts(at) for _, at in s["applied"]) - first[ip]).total_seconds(), 1
            )
    return {
        "scenario": scenario,
        "run_id": state.get("run_id"),
        "end_state": state["state"],
        "attack_sources": sources,
        "contained": f"{sum('applied' in s for s in sources.values())} of {len(sources)}",
        "legitimate_sources_restricted": sorted(
            {ip for ip, _, at in acts if ip.startswith(USER_NET) and at is not None}
        ),
        "user_logins_during_attack": {code: logins.count(code) for code in sorted(set(logins))},
    }


def main(out: Path, scenarios: list[str]) -> int:
    results: list[dict[str, Any]] = json.loads(out.read_text()) if out.exists() else []
    with client() as c:
        post(c, "/api/mode", {"mode": "auto"})
        try:
            for s in scenarios:
                results.append(measure(c, s))
                out.write_text(json.dumps(results, indent=2) + "\n")
                print(json.dumps(results[-1]), flush=True)
        finally:
            post(c, "/api/mode", {"mode": "monitor"})
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]).resolve(), sys.argv[2:]))
