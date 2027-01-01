"""DG1 (docs/engineering/DISTRIBUTED_GUESSING.md): does the distributed-guessing rule ever fire on
stored traffic? Replays every login of every dataset and judges its source right after it.

usage: uv run python scripts/award/dg1_distributed_guessing.py DATASETS_DIR OUT.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from afw.correlation.auth import AuthTracker
from afw.ml.datasets import DatasetStore, LabelIndex, Role

LOGIN_ROUTE = "/login"


def replay(store: DatasetStore, dataset_id: str) -> dict[str, object]:
    labels = LabelIndex(store.manifest(dataset_id))
    tracker = AuthTracker({LOGIN_ROUTE})
    logins = [
        o for o in store.observations(dataset_id) if o.route == LOGIN_ROUTE and o.method == "POST"
    ]
    fired: dict[str, str] = {}
    widest = 0
    for o in sorted(logins, key=lambda o: o.observed_at):
        tracker.add(o)
        if o.username_hash is None:
            continue
        widest = max(widest, len(tracker._failing.get(o.username_hash, {})))
        # asked directly, so a stronger rule firing at the same moment cannot mask it
        if tracker._distributed(o.client_ip, [o.username_hash], o.observed_at):
            fired[str(o.client_ip)] = str(labels.label_ip(o.client_ip) or "unlabelled")
        tracker.prune(o.observed_at)
    return {
        "dataset": dataset_id,
        "logins": len(logins),
        "benign_logins": sum(labels.label_ip(o.client_ip) is Role.BENIGN for o in logins),
        "most_sources_failing_on_one_account": widest,
        "fired": fired,
    }


def main(root: Path, out: Path) -> int:
    store = DatasetStore(root)
    rows = [replay(store, d.name) for d in sorted(root.iterdir()) if d.is_dir()]
    harmed = sum(role != "attack" for r in rows for role in r["fired"].values())  # type: ignore[attr-defined]
    result = {
        "criterion": "DG1: 0 non-attack sources",
        "datasets": len(rows),
        "logins": sum(int(r["logins"]) for r in rows),  # type: ignore[call-overload]
        "benign_logins": sum(int(r["benign_logins"]) for r in rows),  # type: ignore[call-overload]
        "non_attack_sources_fired": harmed,
        "result": "PASS" if harmed == 0 else "FAIL",
        "rows": rows,
    }
    out.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({k: v for k, v in result.items() if k != "rows"}, indent=2))
    return 0 if harmed == 0 else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), Path(sys.argv[2])))
