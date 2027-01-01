"""F1-F3 (docs/engineering/FAILURE_TESTS.md): do restrictions last as long as they should when a
part of the system is gone? No attack is involved: a person's own block and rate limit on an
address nobody uses. Starts every stopped service again and removes what it created.

usage: uv run python scripts/award/failure_live.py OUT.json
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verify_requirements import client, get, post  # isort: skip

SSH = ["ssh", "-F", str(Path.home() / ".config/afw/ssh_config"), "-o", "ConnectTimeout=8"]
SPARE = "10.77.10.251"  # attacker zone, used by nothing
WAF_STATE = "/srv/afw-waf/state.json"


def ssh(host: str, command: str) -> str:
    r = subprocess.run([*SSH, host, command], capture_output=True, text=True, timeout=60)  # noqa: S603
    if r.returncode:
        raise RuntimeError(f"{host}: {command}: {r.stderr[-300:]}")
    return r.stdout


def waf_desired() -> dict[str, Any]:
    out = ssh("waf01", f"sudo cat {WAF_STATE}")
    return json.loads(out[out.index("{") :])["desired"]  # type: ignore[no-any-return]


def backends(c: httpx.Client) -> dict[str, dict[str, Any]]:
    return {b["backend"]: b for b in get(c, "/api/health")["backends"]}


def blocked(c: httpx.Client) -> bool:
    """Read back from FW01 by the controller in its latest cycle."""
    return any(SPARE in (b.get("blocked_sources") or []) for b in backends(c).values())


def restrict(c: httpx.Client, kind: str, duration: int, **more: Any) -> str:
    target = {"type": "source", "source_ip": SPARE}
    body = {"kind": kind, "target": target, "duration_s": duration, "reason": "failure test"}
    return str(post(c, "/api/policies", body | more)["policy_id"])


def revoke(c: httpx.Client, pid: str) -> None:
    r = c.post(f"/api/policies/{pid}/revoke", json={"reason": "failure test over"})
    if r.status_code not in (200, 409, 400):  # already ended: nothing to remove
        r.raise_for_status()


def wait_ready(limit: float = 180) -> float:
    began = time.monotonic()
    while time.monotonic() - began < limit:
        try:
            with client() as c:
                if c.get("/api/readyz").status_code == 200:
                    return round(time.monotonic() - began, 1)
        except httpx.HTTPError:
            pass
        time.sleep(2)
    raise RuntimeError("the controller did not become ready again")


def waf_gone() -> dict[str, Any]:
    """F1: the block on FW01 is checked every 5 s while the WAF helper is down for 200 s."""
    with client() as c:
        pid = restrict(c, "source_block", 600)
        samples: list[bool] = []
        unready = False
        try:
            ssh("waf01", "sudo systemctl stop afw-waf-helper")
            end = time.monotonic() + 200
            while time.monotonic() < end:
                time.sleep(5)
                samples.append(blocked(c))
                unready |= c.get("/api/readyz").status_code == 503
        finally:
            ssh("waf01", "sudo systemctl start afw-waf-helper")
            revoke(c, pid)
        back = wait_ready()
        held = samples[3:]  # the first cycles may still show the state before the block
        return {
            "samples": len(samples),
            "block_present": sum(samples),
            "readiness_reported_it": unready,
            "ready_again_after_s": back,
            "pass": bool(held) and all(held) and unready,
        }


def controller_gone() -> dict[str, Any]:
    """F2: a WAF rate limit must end by itself; contracts stay. F3: what is left is put back."""
    with client() as c:
        pid = restrict(c, "rate_limit", 900, rate_profile="strict")
        before = waf_desired()
        began = time.monotonic()
        ssh("ctrl01", "sudo systemctl stop afw-controller")
        gone: float | None = None
        kept = 0.0
        try:
            while time.monotonic() - began < 200 and gone is None:
                time.sleep(5)
                if SPARE in waf_desired()["rate_limited"]:
                    kept = round(time.monotonic() - began, 1)
                else:
                    gone = round(time.monotonic() - began, 1)
            after = waf_desired()
        finally:
            ssh("ctrl01", "sudo systemctl start afw-controller")
        ready = wait_ready()
    with client() as c:
        time.sleep(6)
        restored = SPARE in waf_desired()["rate_limited"]
        revoke(c, pid)
        time.sleep(6)
        clean = SPARE not in waf_desired()["rate_limited"]
    return {
        "present_at_start": SPARE in before["rate_limited"],
        "last_seen_after_s": kept,
        "gone_after_s": gone,
        "contracts_unchanged": before["contracts"] == after["contracts"],
        "controller_ready_after_s": ready,
        "restored_by_the_controller": restored,
        "removed_after_revocation": clean,
        "pass": SPARE in before["rate_limited"]
        and gone is not None
        and 90 <= gone <= 150
        and before["contracts"] == after["contracts"]
        and restored
        and clean,
    }


def main(out: Path) -> int:
    result = {"F1_waf_gone": waf_gone(), "F2_F3_controller_gone": controller_gone()}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0 if all(r["pass"] for r in result.values()) else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]).resolve()))
