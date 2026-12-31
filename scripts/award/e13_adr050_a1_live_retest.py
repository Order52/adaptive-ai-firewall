"""ADR-050 A1 retest on fresh live data, 2026-12-08: attempt 1's offline reconstruction
(e12_adr050_masked_guard.py) found the original 2026-11-21 AD1 run's observations purged
by retention. The owner approved a fresh short live A1 run instead (vouch new users,
one new unseen user, AskUserQuestion in-session, "Yes, run it"); this script scores that
new unseen user's windows with the same predeclared ADR-050 design (masked-HST OR frozen
sensitive-feature guard), reconstructed from the now-current (unpurged) observations.
Pass bar unchanged from the original A1 predeclaration: champion flags >= 50% (else not
informative), combined decision flags <= half the champion's rate. Run directly on
CTRL01 against the live DB (read-only).

Usage: e13_adr050_a1_live_retest.py out.json
"""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from ipaddress import IPv4Address
from pathlib import Path
from typing import Any

import numpy as np

from afw.cli import _container
from afw.domain.detection import DetectorKind
from afw.ml.challenger_gate import _rate, tumbling
from afw.ml.evaluation import threshold_for_fpr
from afw.profiling.eligibility import SENSITIVE

_ATTACK = ["atk-bruteforce-20261107-validation"]
UNSEEN_USER = IPv4Address("10.77.20.220")
UNSEEN_WINDOW = (
    datetime(2026, 12, 8, 12, 35, tzinfo=UTC),
    datetime(2026, 12, 8, 13, 0, tzinfo=UTC),
)


class CombinedDetector:
    """Masked-HST OR frozen sensitive-feature guard (ADR-050). Same ``.score(x)``
    duck-typed interface as a Detector, so it drops into the existing gate helpers."""

    def __init__(self, det: object, mask: dict[str, float], q99: dict[str, float]) -> None:
        self.det = det
        self.mask = mask
        self.q99 = q99
        from afw.domain.features import FEATURE_NAMES

        self._idx = {n: i for i, n in enumerate(FEATURE_NAMES)}

    def masked(self, x: np.ndarray) -> np.ndarray:
        x = x.copy()
        for name, v in self.mask.items():
            x[:, self._idx[name]] = v
        return x

    def guard_flags(self, x: np.ndarray) -> np.ndarray:
        out = np.zeros(len(x), dtype=bool)
        for name, bound in self.q99.items():
            out |= x[:, self._idx[name]] > bound
        return out

    def score(self, x: np.ndarray) -> np.ndarray:
        """Not a real score (guard is boolean); callers compare >= thr, so emit
        1.0 where the guard fires and the masked HST's own score otherwise."""
        masked_scores = np.asarray(self.det.score(self.masked(x)))  # type: ignore[attr-defined]
        return np.where(self.guard_flags(x), 1.0, masked_scores)


def build_combined(
    det: object, profile: object, cal: list, pc: object
) -> tuple[CombinedDetector, float]:
    from afw.ml.challenger_gate import _rows

    cal_x = _rows(cal)
    mask = {}
    for name in SENSITIVE:
        idx = CombinedDetector(det, {}, {})._idx[name]
        mask[name] = float(np.median(cal_x[:, idx])) if len(cal_x) else 0.0
    q99 = {name: profile.features[name].q99 for name in SENSITIVE}  # type: ignore[attr-defined]
    combined = CombinedDetector(det, mask, q99)
    masked_cal_scores = np.asarray(det.score(combined.masked(cal_x)))  # type: ignore[attr-defined]
    thr = threshold_for_fpr(masked_cal_scores, pc.target_fpr)  # type: ignore[attr-defined]
    # Guard never fires on cal (by construction, q99 is this profile's own bound), so
    # thr for the OR'd decision is just the masked-HST's recalibrated threshold.
    return combined, float(thr)


def a1_analogue(c: object) -> dict[str, Any]:  # type: ignore[no-untyped-def]
    profile, active = c.learning.load_active("rental")  # type: ignore[attr-defined]
    champ = next(m for m in active if m.record.detector is DetectorKind.HALF_SPACE_TREES)
    restored = c.challenger.store.restore("rental", champ.record)  # type: ignore[attr-defined]
    assert restored is not None
    challenger, ckpt = restored
    start, end = UNSEEN_WINDOW
    obs = c.events.observations_between("rental", start, end)  # type: ignore[attr-defined]
    catalog = c.learning.catalog("rental", profile)  # type: ignore[attr-defined]
    wins = c.learning.windows(obs, catalog)  # type: ignore[attr-defined]
    unseen = [w for w in wins if w.source_ip == UNSEEN_USER]
    pc = c.cfg.promotion  # type: ignore[attr-defined]
    h = c.challenger._holdout(  # type: ignore[attr-defined]
        "rental", ["p7-sel", "p7-sel-shift", "a3-sel"], _ATTACK, catalog
    )
    benign = tumbling(h.benign)
    half = len(benign) // 2
    cal = benign[:half]
    combined, thr = build_combined(challenger.detector, profile, cal, pc)
    from afw.ml.challenger_gate import _rows

    champ_thr = champ.record.threshold
    champ_rate = _rate(champ.detector, unseen, champ_thr)
    masked_rate = (
        float(np.mean(np.asarray(challenger.detector.score(combined.masked(_rows(unseen)))) >= thr))
        if unseen
        else 0.0
    )
    combined_rate = _rate(combined, unseen, thr)
    return {
        "checkpoint": ckpt.checkpoint_id,
        "n_learned": challenger.n_learned,
        "unseen_user": str(UNSEEN_USER),
        "unseen_windows": len(unseen),
        "champion_flag_rate": round(champ_rate, 4),
        "challenger_masked_hst_only_rate": round(masked_rate, 4),
        "challenger_combined_rate": round(combined_rate, 4),
        "threshold": round(thr, 6),
        "pass_a1_le_half_champion": combined_rate <= champ_rate / 2 if unseen else None,
        "note": "window spans the ~25 min capture range around the unseen user's first "
        "seen window, not a strict first-10-minutes cut (unlike the original A1 "
        "protocol's ad1_report.py); champion and challenger are scored on the identical "
        "population either way, so the ratio comparison is unaffected.",
    }


def main(path: str) -> None:
    c = _container()
    out = {"a1_analogue": a1_analogue(c)}
    Path(path).write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(sys.argv[1])
