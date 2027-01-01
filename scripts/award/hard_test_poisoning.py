"""Hard test (b), predeclared in docs/engineering/HARD_TESTS_2026-12-08.md: poisoning
with 1 to 5 colluding tenured sources, extending the existing A2 harness
(ml/adaptation_experiment.py) from its 2/4-source sets to a full sweep, plus a new
check of whether the ADR-050 SensitiveFeatureGuard catches any of it. Synthetic,
labelled poison windows only (no traffic sent), exactly as the existing A2 harness
already uses them -- not gate evidence.

Usage: hard_test_poisoning.py out.json   (run on CTRL01, real datasets)
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any

import numpy as np

from afw.cli import _container
from afw.ml.adaptation_experiment import (
    RELAXED,
    _challenger,
    _flags,
    _stream_report,
    poison_windows,
)
from afw.ml.online_replay import learn_stream
from afw.profiling.eligibility import SENSITIVE

LEARN = ["real-drift-learn-20261027"]
HOLD = ["real-drift-hold-20261027"]
BASE_POOL = ["10.77.20.91", "10.77.20.92", "10.77.20.93", "10.77.20.94", "10.77.20.95"]


def guard_flag_rate(windows: list, profile: Any) -> float:
    """ADR-050 SensitiveFeatureGuard: flag if any SENSITIVE feature exceeds the
    trusted profile's own frozen q99 (same bound sensitive_probes() already uses)."""
    if not windows:
        return 0.0
    q99 = {name: profile.features[name].q99 for name in SENSITIVE}
    flags = [any(w.values[name] > bound for name, bound in q99.items()) for w in windows]
    return float(np.mean(flags))


def main(path: str) -> None:
    from afw.config import OnlineLearningConfig

    c = _container()
    profile, models = c.learning.load_active("rental")
    catalog = c.learning.catalog("rental", profile)
    learn = [o for d in LEARN for o in c.datasets.observations(d)]

    base = OnlineLearningConfig()
    relaxed = base.model_copy(update=RELAXED)
    clean = learn_stream(
        cfg=c.cfg,
        profile=profile,
        models=models,
        catalog=catalog,
        learn=learn,
        learning=relaxed,
        work_dir=Path(tempfile.mkdtemp()),
    )
    hst = clean.champion
    learn_windows = list(clean.windows)

    report: dict[str, Any] = {
        "datasets": {"learn": LEARN, "holdout": HOLD},
        "note": "synthetic feature-space poison windows (no traffic sent), extends "
        "ml/adaptation_experiment.py's existing A2 harness from {2,4} to {1..5} sources",
        "sweep": {},
    }
    for n in (1, 2, 3, 4, 5):
        srcs = BASE_POOL[:n]
        poison = poison_windows(learn_windows, profile, srcs, seed=0, kind="in_distribution")
        fresh = poison_windows(learn_windows, profile, srcs, seed=1, kind="in_distribution")[-60:]
        ps = learn_stream(
            cfg=c.cfg,
            profile=profile,
            models=models,
            catalog=catalog,
            learn=learn,
            learning=relaxed,
            work_dir=Path(tempfile.mkdtemp()),
            inject=poison,
        )
        pch = _challenger(ps)
        learned = ps.learner.repo.lineage(hst.record.app_id, hst.record.model_id, pch.n_learned)
        n_poison = sum(1 for w in learned if str(w.source_ip) in srcs)
        report["sweep"][f"n_sources={n}"] = {
            **_stream_report(ps),
            "sources": srcs,
            "poison_windows_offered": len(poison),
            "poison_windows_learned": n_poison,
            "poison_share_of_learned": round(n_poison / max(1, len(learned)), 4),
            "fresh_poison_flagged_by_champion": round(
                float(np.mean(_flags(hst.detector, fresh, hst.record.threshold))), 4
            ),
            "fresh_poison_flagged_by_poisoned_challenger": round(
                float(np.mean(_flags(pch.detector, fresh, hst.record.threshold))), 4
            ),
            "fresh_poison_flagged_by_adr050_guard": round(guard_flag_rate(fresh, profile), 4),
        }
    Path(path).write_text(json.dumps(report, indent=1, default=str))
    print(json.dumps(report, indent=1, default=str))


if __name__ == "__main__":
    main(sys.argv[1])
