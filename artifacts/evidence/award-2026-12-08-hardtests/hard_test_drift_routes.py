"""Hard test (c), predeclared in docs/engineering/HARD_TESTS_2026-12-08.md: a real-data
proxy for route/app-version drift (no dataset in this lab represents a real app
redeploy, and fabricating a benign-drift generator would be the same rule violation
as an attack generator). Measures, on real already-recorded benign holdouts, the rate
of legitimate windows with unknown_route_frac > 0 against each trusted profile version
already on disk (v2, v3, v4), and whether that alone crosses the statistical/ML or the
ADR-050 masked-HST thresholds absent any other evidence.

Usage: hard_test_drift_routes.py out.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import numpy as np

from afw.cli import _container
from afw.domain.detection import DetectorKind
from afw.ml.challenger_gate import _rate

HOLDOUTS = ["p7-sel", "p7-sel-shift", "a3-sel", "real-drift-hold-20261027"]


def main(path: str) -> None:
    c = _container()
    result: dict[str, Any] = {"holdouts": HOLDOUTS, "versions": {}}
    for v in (2, 3, 4):
        loaded = c.learning.load_version("rental", v)
        if loaded is None:
            result["versions"][f"v{v}"] = "not found"
            continue
        profile, models = loaded
        catalog = c.learning.catalog("rental", profile)
        wins = [
            w for d in HOLDOUTS for w in c.learning.windows(c.datasets.observations(d), catalog)
        ]
        unk_frac = [w.values.get("unknown_route_frac", 0.0) for w in wins]
        unk_rate = float(np.mean([u > 0 for u in unk_frac])) if wins else None
        row: dict[str, Any] = {
            "n_windows": len(wins),
            "unknown_route_frac_gt_0_rate": round(unk_rate, 4) if unk_rate is not None else None,
            "mean_unknown_route_frac": round(float(np.mean(unk_frac)), 4) if wins else None,
        }
        for m in models:
            flags = _rate(m.detector, wins, m.record.threshold)
            row[f"{m.record.detector.value}_flag_rate"] = round(flags, 4)
            if m.record.detector is DetectorKind.HALF_SPACE_TREES and wins:
                only_unk = [w for w in wins if w.values.get("unknown_route_frac", 0.0) > 0]
                row["hst_flag_rate_on_unknown_route_windows_only"] = (
                    round(_rate(m.detector, only_unk, m.record.threshold), 4) if only_unk else None
                )
        result["versions"][f"v{v}"] = row
    Path(path).write_text(json.dumps(result, indent=1, default=str))
    print(json.dumps(result, indent=1, default=str))


if __name__ == "__main__":
    main(sys.argv[1])
