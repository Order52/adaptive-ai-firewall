"""W3 (descriptive, not a gate): what the controller's IDS-only path does with the recorded
network-family runs. Replays the stored IDS alerts through the live correlation and decision
engines and reports whether, and how soon after the first attack alert, a WATCH is proposed.
IDS alone never authorizes a traffic-affecting change (M5), so containment is not measured.
Usage: net_family_ids_only.py out.json
"""

from __future__ import annotations

import json
import sys
from datetime import timedelta
from pathlib import Path

from afw.cli import _container
from afw.correlation.engine import CorrelationEngine
from afw.ml.datasets import Role
from afw.policy.decision import DecisionEngine

RUNS = [
    "atk-portscan-20261126-1", "atk-portscan-20261206-2",
    "atk-sshguess-20261126-1", "atk-sshguess-20261206-2",
]  # fmt: skip


def main(out: str) -> None:
    c = _container()
    res = {}
    for ds in RUNS:
        m = c.datasets.manifest(ds)
        alerts = sorted(c.datasets.ids_alerts(ds), key=lambda a: a.observed_at)
        atk = {s.ip for s in m.sources if s.role is Role.ATTACK}
        eng = CorrelationEngine(c.cfg.risk)
        dec = DecisionEngine(c.cfg)
        first = next((a for a in alerts if a.src_ip in atk), None)
        watch_at = None
        max_score = 0.0
        kinds: dict[str, int] = {}
        for a in alerts:
            eng.add_ids(a)
            if a.src_ip not in atk:
                continue
            ra = eng.assess_ids_only("rental", a.src_ip, a.observed_at)
            if ra is None:
                continue
            max_score = max(max_score, ra.score)
            intent = dec.decide(ra, 0, a.observed_at)
            k = intent.kind.value if intent else "none"
            kinds[k] = kinds.get(k, 0) + 1
            if intent is not None and watch_at is None:
                watch_at = a.observed_at
        res[ds] = {
            "ids_alerts": len(alerts),
            "attack_alerts": sum(1 for a in alerts if a.src_ip in atk),
            "benign_source_alerts": sum(1 for a in alerts if a.src_ip not in atk),
            "first_attack_alert": str(first.observed_at) if first else None,
            "first_watch_after_s": None
            if watch_at is None or first is None
            else round((watch_at - first.observed_at).total_seconds(), 1),
            "decisions_on_attack_source": kinds,
            "max_ids_only_score": max_score,
            "watch_threshold": c.cfg.risk.watch,
            "signatures": sorted({a.signature for a in alerts if a.src_ip in atk}),
            "traffic_affecting_possible": any(k in kinds for k in ("rate_limit", "source_block")),
            "max_watch_latency_limit_s": timedelta(seconds=180).total_seconds(),
        }
    Path(out).write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main(sys.argv[1])
