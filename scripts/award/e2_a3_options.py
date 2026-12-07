"""W2 (docs/engineering/AWARD_EXPERIMENTS.md): the A3 ``sensitive_invariance`` options,
measured offline on the stored live challenger checkpoint. Nothing is written to the gate.

Rows: ``status_quo`` (reproduces the gate), ``option_B`` (threshold bounded by the champion's)
and ``option_A`` (probe flagged by the HST or by the fixed security-path ceilings).
Usage: e2_a3_options.py out.json   (AFW_DATA_DIR = copy of the controller data)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

from afw.cli import _container
from afw.domain.detection import DetectorKind
from afw.ml.challenger_gate import _rate, _rows, matched_sensitivity, tumbling
from afw.ml.evaluation import threshold_for_fpr
from afw.ml.security_path import SecurityPath
from afw.profiling.eligibility import SENSITIVE

_ATTACK = ["atk-bruteforce-20261107-validation"]
HOLDOUTS = {
    "primary": (["p7-sel", "p7-sel-shift", "a3-sel"], _ATTACK),
    "secondary": (["a4-final", "a4-final-shift", "a4-final-hh"], _ATTACK),
}


def sens_decision(champ, champ_thr, ch, ch_thr, bases, profile, sp):  # type: ignore[no-untyped-def]
    """Option A: flagged = HST flag or fixed-ceiling flag, per matched base."""
    k = len(SENSITIVE)
    from afw.ml.challenger_gate import sensitive_probes

    probes = sensitive_probes(bases, profile)
    x = _rows(bases)
    both = (np.asarray(champ.score(x)) < champ_thr) & (np.asarray(ch.score(x)) < ch_thr)
    out = {}
    for j, name in enumerate(SENSITIVE):
        sel = [probes[i * k + j] for i in np.flatnonzero(both)]
        if not sel:
            out[name] = {"champion": 0.0, "challenger": 0.0}
            continue
        xs = _rows(sel)
        rule = sp.ceiling_flags(sel)
        out[name] = {
            "champion": float(np.mean((np.asarray(champ.score(xs)) >= champ_thr) | rule)),
            "challenger": float(np.mean((np.asarray(ch.score(xs)) >= ch_thr) | rule)),
            "rule_only": float(np.mean(rule)),
        }
    return {"matched_bases": int(both.sum()), "per_feature": out}


def main(path: str) -> None:
    c = _container()
    profile, active = c.learning.load_active("rental")  # type: ignore[misc]
    champ = next(m for m in active if m.record.detector is DetectorKind.HALF_SPACE_TREES)
    restored = c.challenger.store.restore("rental", champ.record)
    assert restored is not None
    challenger, ckpt = restored
    pc = c.cfg.promotion
    sp = SecurityPath()
    result: dict[str, object] = {
        "checkpoint": ckpt.checkpoint_id,
        "n_learned": challenger.n_learned,
        "champion_threshold": champ.record.threshold,
    }
    for hname, (benign_ids, attack_ids) in HOLDOUTS.items():
        h = c.challenger._holdout(
            "rental", benign_ids, attack_ids, c.learning.catalog("rental", profile)
        )
        benign = tumbling(h.benign)
        half = len(benign) // 2
        cal, test = benign[:half], benign[half:]
        attack = tumbling(h.attack)
        recal = threshold_for_fpr(np.asarray(challenger.detector.score(_rows(cal))), pc.target_fpr)
        cthr = champ.record.threshold
        rows = {}
        for name, thr in (
            ("status_quo", recal),
            ("option_B", min(recal, cthr)),
            ("option_A", recal),
        ):
            if name == "option_A":
                sens = sens_decision(
                    champ.detector, cthr, challenger.detector, thr, test, profile, sp
                )
            else:
                sens = matched_sensitivity(
                    champ.detector, cthr, challenger.detector, thr, test, profile
                )
            deltas = {
                n: round(f["challenger"] - f["champion"], 4) for n, f in sens["per_feature"].items()
            }
            ch_fpr = _rate(challenger.detector, test, thr)
            champ_fpr = _rate(champ.detector, test, cthr)
            ch_rec = _rate(challenger.detector, attack, thr)
            champ_rec = _rate(champ.detector, attack, cthr)
            worst = min(deltas.values())
            fpr_limit = max(champ_fpr, 2 * pc.target_fpr)
            rows[name] = {
                "threshold": round(float(thr), 6),
                "matched_bases": sens["matched_bases"],
                "per_feature_delta": deltas,
                "per_feature": {
                    n: {k: round(v, 4) for k, v in f.items()}
                    for n, f in sens["per_feature"].items()
                },
                "crit1_worst_delta_ge_-0.05": worst >= -pc.sensitive_tolerance,
                "challenger_fpr": round(ch_fpr, 4),
                "champion_fpr": round(champ_fpr, 4),
                "crit2_fpr_not_worse": ch_fpr <= fpr_limit,
                "challenger_recall": round(ch_rec, 4),
                "champion_recall": round(champ_rec, 4),
                "n_attack_windows": len(attack),
                "crit3_recall_ok": ch_rec >= champ_rec - pc.recall_tolerance,
                "crit4_fpr_le_half_champion": ch_fpr <= champ_fpr / 2,
            }
            crits = (
                "crit1_worst_delta_ge_-0.05",
                "crit2_fpr_not_worse",
                "crit3_recall_ok",
                "crit4_fpr_le_half_champion",
            )
            rows[name]["all_criteria"] = all(rows[name][k] for k in crits)
        result[hname] = {"n_test": len(test), "n_cal": len(cal), "options": rows}
    Path(path).write_text(json.dumps(result, indent=1))
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main(sys.argv[1])
