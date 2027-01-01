"""F4 (docs/engineering/FAILURE_TESTS.md): one address runs the same dashboard attack three times in
auto mode. What happens to it while its longer block waits for a person?

Uses the dashboard's own attack; only its choice of a fresh address is overridden. Restores monitor
mode, the address counter, and ends what is left.

usage: uv run python scripts/award/failure_repeat.py OUT.json LAST_OCTET SCENARIO
"""

from __future__ import annotations

import json
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from measure_demo_attacks import measure

from verify_requirements import client, get, policies, post  # isort: skip

NEXT = Path.home() / ".config/afw/demo/next_atk"
INTERIM = "interim_until_approved"


def blocked(c: Any) -> set[str]:
    return {ip for b in get(c, "/api/health")["backends"] for ip in b.get("blocked_sources") or []}


def brief(p: dict[str, Any]) -> dict[str, Any]:
    i = p["intent"]
    applied = [h["at"] for h in p["history"] if h["to_state"] == "enforced"]
    return {
        "policy_id": p["policy_id"],
        "kind": i["kind"],
        "duration_s": i["duration_s"],
        "stands_in": INTERIM in i["reason_codes"],
        "state": p["state"],
        "waited_for_approval": any(h["to_state"] == "pending_approval" for h in p["history"]),
        "created": p["created_at"],
        "applied": applied[0] if applied else None,
    }


def main(out: Path, octet: int, scenario: str) -> int:
    ip, counter, began = f"10.77.10.{octet}", NEXT.read_text(), time.time()
    runs: list[dict[str, Any]] = []

    def mine(c: Any) -> list[dict[str, Any]]:
        return [
            p
            for p in policies(c)
            if p["intent"]["target"].get("source_ip") == ip
            and p["intent"]["kind"] != "watch"
            and datetime.fromisoformat(p["created_at"]).timestamp() >= began
        ]

    with client() as c:
        post(c, "/api/mode", {"mode": "auto"})
        try:
            for _ in range(3):
                NEXT.write_text(f"{octet}\n")
                r = measure(c, scenario)
                runs.append({k: r[k] for k in ("contained", "legitimate_sources_restricted")})
                runs[-1]["decisions"] = [brief(p) for p in mine(c)]
                out.write_text(json.dumps({"source": ip, "runs": runs}, indent=2) + "\n")
                while any(
                    ip in (b.get("blocked_sources") or [])
                    for b in get(c, "/api/health")["backends"]
                ):
                    if len(runs) == 3:
                        break
                    time.sleep(5)
        finally:
            post(c, "/api/mode", {"mode": "monitor"})
            NEXT.write_text(counter)
            for p in mine(c):
                if p["state"] in ("enforced", "pending_approval", "applied_unverified", "unknown"):
                    c.post(f"/api/policies/{p['policy_id']}/revoke", json={"reason": "test over"})
    last = runs[-1]["decisions"]
    waits = [d for d in last if d["kind"] == "source_block" and d["waited_for_approval"]]
    stood_in = [d for d in last if d["stands_in"] and d["applied"]]
    applied_blocks = [d for d in last if d["applied"] and d["kind"] == "source_block"]
    ok = (
        bool(waits)
        and bool(stood_in)
        and all(d["duration_s"] <= 300 for d in applied_blocks)
        and not any(r["legitimate_sources_restricted"] for r in runs)
    )
    out.write_text(json.dumps({"source": ip, "runs": runs, "pass": ok}, indent=2) + "\n")
    print(json.dumps({"runs": runs, "pass": ok}, indent=1))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]).resolve(), int(sys.argv[2]), sys.argv[3]))
