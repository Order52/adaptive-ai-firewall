"""Session detector study (docs/engineering/SESSION_DETECTOR.md). Two stages, run in this order:

  choose DATASETS OUT_DIR             fit on benign users, compare the candidates on validation
                                      users and development attacks, freeze the winner
  score  OUT_DIR DATASETS [DATASETS]  score the frozen winner ONCE on the held-out recordings

The held-out recordings are named only in the second stage, which refuses to run twice.
"""

from __future__ import annotations

import fnmatch
import json
import sys
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from afw.domain.events import HttpObservation
from afw.ml.datasets import DatasetStore, LabelIndex, Role
from afw.ml.session import (
    FEATURE_ORDER,
    MAX_REQUESTS,
    MIN_REQUESTS,
    Navigation,
    SessionModel,
    SessionModelKind,
    session_row,
)
from afw.ml.supervised import wilson

FIT = ("p7-train", "nv1-train", "nv2-train", "n2-benign-train")
VALIDATION = ("p7-val", "nv1-val", "nv2-val", "n2-benign-val")
DEVELOPMENT = ("atk-bruteforce-*", "atk-sqli-*")
HELD_BENIGN = ("a3-sel*", "a4-sel*", "a4-final*", "p6-final*", "p7-sel*", "nv2-test*")
HELD_ATTACKS = (
    "atk-contentdisc-*",
    "atk-lowslow-*",
    "demo-content-discovery-*",
    "demo-xss-probe-*",
    "demo-path-traversal-*",
    "demo-command-injection-*",
    "demo-credential-spraying-*",
    "demo-catalog-scraping-*",
    "demo-distributed-guessing-*",
)
LENGTHS = (60, 120, 300)
HOP = timedelta(seconds=5)
MAX_VALIDATION_FLAGGED = 1


@dataclass
class Source:
    dataset: str
    ip: str
    role: str
    attack_type: str | None
    obs: list[HttpObservation]


def load(path: Path) -> list[Source]:
    store = DatasetStore(path.parent)
    manifest = store.manifest(path.name)
    labels = LabelIndex(manifest)
    kinds = {str(s.ip): s.attack_type for s in manifest.sources}
    by: dict[str, list[HttpObservation]] = defaultdict(list)
    for o in store.observations(path.name):
        by[str(o.client_ip)].append(o)
    out = []
    for ip, obs in by.items():
        role = labels.label_ip(obs[0].client_ip)
        if role in (Role.BENIGN, Role.ATTACK):
            obs.sort(key=lambda o: o.observed_at)
            out.append(Source(path.name, ip, role.value, kinds.get(ip), obs))
    return out


def sessions(
    obs: list[HttpObservation], nav: Navigation, length_s: int
) -> list[tuple[datetime, list[float]]]:
    """What a live controller would have judged, every 5 s while the source is active."""
    out = []
    lo = hi = 0
    at = obs[0].observed_at + HOP
    while hi < len(obs):
        seen = hi
        while hi < len(obs) and obs[hi].observed_at < at:
            hi += 1
        while obs[lo].observed_at < at - timedelta(seconds=length_s) and lo < hi:
            lo += 1
        if hi > seen and hi - lo >= MIN_REQUESTS:
            out.append((at, session_row(obs[max(lo, hi - MAX_REQUESTS) : hi], nav)))
        at += HOP
    return out


def rows_of(nav: Navigation, length_s: int, s: Source) -> list[tuple[datetime, list[float]]]:
    return sessions(s.obs, nav, length_s)


def steady(scores: np.ndarray) -> np.ndarray:
    """Two judgements in a row must agree: one odd moment is not a finding."""
    return np.minimum(scores[1:], scores[:-1]) if len(scores) > 1 else np.empty(0)


def peak(model: SessionModel, rows: list[tuple[datetime, list[float]]]) -> float:
    if len(rows) < 2:
        return 0.0
    return float(steady(model.score(np.array([r for _, r in rows]))).max())


def flagged_after(
    model: SessionModel, s: Source, rows: list[tuple[datetime, list[float]]]
) -> float | None:
    if len(rows) < 2:
        return None
    hits = np.flatnonzero(steady(model.score(np.array([r for _, r in rows]))) > model.threshold)
    if not len(hits):
        return None
    return (rows[int(hits[0]) + 1][0] - s.obs[0].observed_at).total_seconds()


def find(roots: list[Path], patterns: tuple[str, ...]) -> list[Path]:
    return sorted(
        d
        for root in roots
        for d in root.iterdir()
        if d.is_dir() and any(fnmatch.fnmatch(d.name, p) for p in patterns)
    )


def load_all(ex: ProcessPoolExecutor, paths: list[Path]) -> list[Source]:
    return [s for group in ex.map(load, paths) for s in group]


def choose(root: Path, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    table: list[dict[str, Any]] = []
    best: tuple[tuple[float, ...], SessionModel] | None = None
    with ProcessPoolExecutor(10) as ex:
        fit = load_all(ex, [root / d for d in FIT])
        val = load_all(ex, [root / d for d in VALIDATION])
        dev = [s for s in load_all(ex, find([root], DEVELOPMENT)) if s.role == "attack"]
        nav = Navigation().fit(s.obs for s in fit)
        for length in LENGTHS:
            job = partial(rows_of, nav, length)
            fit_rows = [r for rows in ex.map(job, fit, chunksize=2) for _, r in rows]
            val_rows = list(ex.map(job, val, chunksize=2))
            dev_rows = list(ex.map(job, dev, chunksize=2))
            for simplicity, kind in enumerate(SessionModelKind):
                model = SessionModel(kind, length)
                model.nav = nav
                model.fit(np.array(fit_rows))
                peaks = sorted((peak(model, r) for r in val_rows), reverse=True)
                model.threshold = peaks[MAX_VALIDATION_FLAGGED]
                times = [flagged_after(model, s, r) for s, r in zip(dev, dev_rows, strict=True)]
                found = [t for t in times if t is not None]
                margin = min(peak(model, r) for r in dev_rows) / model.threshold
                table.append(
                    {
                        "model": kind.value,
                        "session_s": length,
                        "threshold": round(model.threshold, 4),
                        "validation_users_flagged": sum(p > model.threshold for p in peaks),
                        "validation_users": len(peaks),
                        "development_attacks_flagged": len(found),
                        "development_attacks": len(dev),
                        "median_seconds": float(np.median(found)) if found else None,
                        "weakest_attack_over_threshold": round(margin, 2),
                    }
                )
                print(table[-1], flush=True)
                key = (float(len(found)), -float(simplicity), -float(length))
                if best is None or key > best[0]:
                    best = (key, model)
    assert best is not None
    joblib.dump(best[1], out / "frozen.joblib")
    chosen = {"model": best[1].kind.value, "session_s": best[1].length_s}
    (out / "choose.json").write_text(
        json.dumps({"chosen": chosen, "candidates": table}, indent=2) + "\n"
    )
    print("frozen:", chosen)


def without_waf(s: Source) -> Source:
    return Source(s.dataset, s.ip, s.role, s.attack_type, [o for o in s.obs if not o.waf_blocked])


def judge(model: SessionModel, s: Source) -> dict[str, Any]:
    rows = sessions(s.obs, model.nav, model.length_s) if s.obs else []
    t = flagged_after(model, s, rows)
    top = max(rows, key=lambda r: float(model.score(np.array(r[1]))[0]))[1] if rows else None
    return {
        "dataset": s.dataset,
        "ip": s.ip,
        "role": s.role,
        "attack_type": s.attack_type,
        "requests": len(s.obs),
        "judged": len(rows) >= 2,
        "peak_over_threshold": round(peak(model, rows) / model.threshold, 3),
        "flagged_after_s": t,
        "drivers": model.drivers(np.array(top)) if top is not None else [],
    }


def score(out: Path, roots: list[Path]) -> None:
    result = out / "held-out.json"
    if result.exists():
        raise SystemExit("the held-out recordings have already been scored; they are scored once")
    model: SessionModel = joblib.load(out / "frozen.joblib")
    with ProcessPoolExecutor(10) as ex:
        sources = load_all(ex, find(roots, HELD_BENIGN + HELD_ATTACKS))
        rows = list(ex.map(partial(judge, model), sources, chunksize=2))
        bare = [without_waf(s) for s in sources if s.role == "attack"]
        bare_rows = list(ex.map(partial(judge, model), bare, chunksize=2))
    users = [r for r in rows if r["role"] == "benign"]
    wrong = [r for r in users if r["flagged_after_s"] is not None]
    lo, hi = wilson(len(wrong), len(users))

    def families(rs: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        by: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for r in rs:
            if r["role"] == "attack":
                by[str(r["attack_type"])].append(r)
        return {
            k: {
                "sources": len(v),
                "judged": sum(r["judged"] for r in v),
                "flagged": sum(r["flagged_after_s"] is not None for r in v),
                "median_seconds": float(
                    np.median([r["flagged_after_s"] for r in v if r["flagged_after_s"] is not None])
                )
                if any(r["flagged_after_s"] is not None for r in v)
                else None,
            }
            for k, v in sorted(by.items())
        }

    summary = {
        "model": model.kind.value,
        "session_s": model.length_s,
        "features": list(FEATURE_ORDER),
        "legitimate_users": len(users),
        "legitimate_users_judged": sum(r["judged"] for r in users),
        "legitimate_users_flagged": len(wrong),
        "legitimate_flagged_ci95": [round(lo, 4), round(hi, 4)],
        "attack_types": families(rows),
        "attack_types_without_waf_refused_requests": families(bare_rows),
    }
    result.write_text(json.dumps({"summary": summary, "sources": rows}, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
    for r in wrong:
        print("FLAGGED USER", r)


if __name__ == "__main__":
    if sys.argv[1] == "choose":
        choose(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        score(Path(sys.argv[2]), [Path(p) for p in sys.argv[3:]])
