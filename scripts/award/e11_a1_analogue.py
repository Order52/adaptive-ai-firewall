"""E1.1 criterion 3 (docs/engineering/AWARD_EXPERIMENTS.md): share of benign tumbling windows
of the gated attack runs that each profile's HST flags, at its stored threshold.

Offline replay of stored datasets only. Run with AFW_DATA_DIR pointing at a copy of the
controller data. Usage: e11_a1_analogue.py out.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

from afw.cli import _container
from afw.domain.detection import DetectorKind
from afw.ml.challenger_gate import tumbling
from afw.ml.datasets import LabelIndex, Role

RUNS = [
    "atk-bruteforce-20261107-1", "atk-bruteforce-20261107-2", "atk-bruteforce-20261107-3",
    "atk-sqli-20261109-1", "atk-sqli-20261126-2", "atk-sqli-20261126-3", "atk-sqli-20261206-2",
]  # fmt: skip


def main(out: str) -> None:
    c = _container()
    res: dict[str, object] = {}
    trained_sources: dict[int, set[str]] = {}
    for v in (2, 3, 4):
        profile, models = c.learning.load_version("rental", v)
        trained = set()
        for ds in profile.provenance.dataset_ids:
            trained |= {str(s.ip) for s in c.datasets.manifest(ds).sources}
        trained_sources[v] = trained
        hst = next(m for m in models if m.record.detector is DetectorKind.HALF_SPACE_TREES)
        flagged = total = 0
        per_user: dict[str, list[int]] = {}
        for ds in RUNS:
            labels = LabelIndex(c.datasets.manifest(ds))
            wins = c.learning.windows(
                c.datasets.observations(ds), c.learning.catalog("rental", profile)
            )
            ben = tumbling([w for w in wins if labels.label(w) is Role.BENIGN])
            if not ben:
                continue
            sc = np.asarray(hst.detector.score(np.array([w.as_row() for w in ben], dtype=float)))
            fl = sc >= hst.record.threshold
            flagged += int(fl.sum())
            total += len(ben)
            for w, f in zip(ben, fl, strict=True):
                per_user.setdefault(f"{ds}:{w.source_ip}", []).append(int(f))
        res[f"v{v}"] = {
            "hst_threshold": hst.record.threshold,
            "benign_tumbling_windows": total,
            "flagged": flagged,
            "flag_rate": round(flagged / total, 4) if total else None,
            "users": len(per_user),
            "users_with_any_flag": sum(1 for x in per_user.values() if any(x)),
        }
    benign_ips = {
        str(s.ip) for ds in RUNS for s in c.datasets.manifest(ds).sources if s.role is Role.BENIGN
    }
    res["benign_ips_in_runs"] = sorted(benign_ips)
    res["overlap_with_training_sources"] = {
        f"v{v}": sorted(benign_ips & t) for v, t in trained_sources.items()
    }
    v2 = res["v2"]["flag_rate"]  # type: ignore[index]
    v3 = res["v3"]["flag_rate"]  # type: ignore[index]
    res["criterion_3"] = {
        "v2_flags_at_least_half": v2 is not None and v2 >= 0.5,
        "v3_at_most_half_of_v2": v2 is not None and v3 is not None and v3 <= v2 / 2,
    }
    Path(out).write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main(sys.argv[1])
