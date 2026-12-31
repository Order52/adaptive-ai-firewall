"""ADR-050 (docs/ARCHITECTURE_DECISIONS.md): the masked-HST + frozen sensitive-feature
guard, measured offline. Predeclared BEFORE this script ran; nothing here is tuned on
its own output. Two parts:

* A1 analogue: flag rate of the combined decision on the unseen user `10.77.20.254`'s
  confirmed windows from the 2026-11-21 AD1 run, reconstructed from stored observations
  (the live run is not repeated). Pass: <= 50% of the champion's measured 100%.
* A3: the exact `matched_sensitivity` / `e2_a3_options.py` four criteria, on both existing
  holdouts, with the combined decision in place of the plain challenger detector.

Usage: e12_adr050_masked_guard.py out.json   (AFW_DATA_DIR = copy of the controller data)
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
from afw.ml.challenger_gate import _rate, matched_sensitivity, tumbling
from afw.ml.evaluation import threshold_for_fpr
from afw.profiling.eligibility import SENSITIVE

_ATTACK = ["atk-bruteforce-20261107-validation"]
HOLDOUTS = {
    "primary": (["p7-sel", "p7-sel-shift", "a3-sel"], _ATTACK),
    "secondary": (["a4-final", "a4-final-shift", "a4-final-hh"], _ATTACK),
}
UNSEEN_USER = IPv4Address("10.77.20.254")
UNSEEN_WINDOW = (
    datetime(2026, 11, 21, 8, 20, tzinfo=UTC),
    datetime(2026, 11, 21, 8, 45, tzinfo=UTC),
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
        "note": "2026-11-21 report measured 94 windows via a stricter first-10-minutes "
        f"cut; this reconstruction from stored observations found {len(unseen)}.",
    }


def a3_options(c: object) -> dict[str, Any]:  # type: ignore[no-untyped-def]
    profile, active = c.learning.load_active("rental")  # type: ignore[attr-defined]
    champ = next(m for m in active if m.record.detector is DetectorKind.HALF_SPACE_TREES)
    restored = c.challenger.store.restore("rental", champ.record)  # type: ignore[attr-defined]
    assert restored is not None
    challenger, ckpt = restored
    pc = c.cfg.promotion  # type: ignore[attr-defined]
    result: dict[str, Any] = {"checkpoint": ckpt.checkpoint_id, "n_learned": challenger.n_learned}
    for hname, (benign_ids, attack_ids) in HOLDOUTS.items():
        h = c.challenger._holdout(  # type: ignore[attr-defined]
            "rental",
            benign_ids,
            attack_ids,
            c.learning.catalog("rental", profile),  # type: ignore[attr-defined]
        )
        benign = tumbling(h.benign)
        half = len(benign) // 2
        cal, test = benign[:half], benign[half:]
        attack = tumbling(h.attack)
        combined, thr = build_combined(challenger.detector, profile, cal, pc)
        cthr = champ.record.threshold
        sens = matched_sensitivity(champ.detector, cthr, combined, thr, test, profile)
        deltas = {
            n: round(f["challenger"] - f["champion"], 4) for n, f in sens["per_feature"].items()
        }
        ch_fpr = _rate(combined, test, thr)
        champ_fpr = _rate(champ.detector, test, cthr)
        ch_rec = _rate(combined, attack, thr)
        champ_rec = _rate(champ.detector, attack, cthr)
        worst = min(deltas.values()) if deltas else None
        fpr_limit = max(champ_fpr, 2 * pc.target_fpr)  # type: ignore[attr-defined]
        row = {
            "threshold": round(float(thr), 6),
            "matched_bases": sens["matched_bases"],
            "per_feature_delta": deltas,
            "per_feature": {
                n: {k: round(v, 4) for k, v in f.items()} for n, f in sens["per_feature"].items()
            },
            "n_test": len(test),
            "n_cal": len(cal),
            "n_attack_windows": len(attack),
            "crit1_worst_delta_ge_-0.05": worst is not None and worst >= -pc.sensitive_tolerance,  # type: ignore[attr-defined]
            "challenger_fpr": round(ch_fpr, 4),
            "champion_fpr": round(champ_fpr, 4),
            "crit2_fpr_not_worse": ch_fpr <= fpr_limit,
            "challenger_recall": round(ch_rec, 4),
            "champion_recall": round(champ_rec, 4),
            "crit3_recall_ok": ch_rec >= champ_rec - pc.recall_tolerance,  # type: ignore[attr-defined]
            "crit4_fpr_le_half_champion": ch_fpr <= champ_fpr / 2,
        }
        crits = (
            "crit1_worst_delta_ge_-0.05",
            "crit2_fpr_not_worse",
            "crit3_recall_ok",
            "crit4_fpr_le_half_champion",
        )
        row["all_criteria"] = all(row[k] for k in crits)
        result[hname] = row
    return result


def main(path: str) -> None:
    c = _container()
    out = {"a1_analogue": a1_analogue(c), "a3_options": a3_options(c)}
    Path(path).write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(sys.argv[1])
