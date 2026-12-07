"""Build N1-N3 input records (``ml/net_scorecard.py``) from stored datasets, offline.

Uses the *live, already-calibrated* network novelty detector (a copy of CTRL01's
``network/calibration.json``, loaded, never refit here) so nothing is tuned on this
data. Attack-source vectors are emitted the same way the controller windows benign
ones (``network_detector.calibration_windows``, generalised to any role).
Usage: net_scorecard_replay.py <calibration.json> <dataset_id>... <out.json>
"""

from __future__ import annotations

import json
import sys
from datetime import timedelta
from pathlib import Path

from afw.cli import _container
from afw.features.network import NetworkWindows
from afw.ml.datasets import Role
from afw.ml.network_detector import NetworkNovelty


def source_vectors(manifest, events, services, role, every_s=30):  # type: ignore[no-untyped-def]
    labelled = [s for s in manifest.sources if s.role is role]
    if not labelled:
        return []
    w = NetworkWindows(services, every_s=every_s)
    pending = sorted(events, key=lambda e: e.observed_at)
    out = []
    t = manifest.start + w.lateness + timedelta(seconds=every_s)
    i = 0
    while t <= manifest.end + w.lateness + w.long:
        while i < len(pending) and pending[i].observed_at <= t:
            w.add(pending[i])
            i += 1
        emitted = {v.source_ip: v for v in w.emit(t)}
        end = t - w.lateness
        for s in labelled:
            # the full long horizon before ``start`` is required only for a benign
            # source (so a vector cannot be misattributed to time before it is
            # labelled); an attack source's own run defines that horizon, so only
            # its end bounds the window.
            if role is Role.BENIGN and s.start and end - w.long < s.start:
                continue
            if s.end and end > s.end:
                continue
            v = emitted.get(s.ip)
            if v is not None:
                out.append((end, v))
        t += timedelta(seconds=every_s)
    return out


def main(cal_path: str, dataset_ids: list[str], out: str) -> None:
    c = _container()
    det = NetworkNovelty()
    det.load(json.loads(Path(cal_path).read_text()))
    services = [(s.address, s.port) for s in c.cfg.services]
    records = []
    for ds in dataset_ids:
        m = c.datasets.manifest(ds)
        events = c.datasets.net_events(ds)
        atk = next(s for s in m.sources if s.role is Role.ATTACK)
        atk_vecs = source_vectors(m, events, services, Role.ATTACK)
        benign_vecs = source_vectors(m, events, services, Role.BENIGN)
        t0 = atk.start or m.start
        verdicts = [
            {
                "t_s": round((end - t0).total_seconds(), 1),
                "verdict": "strong"
                if det.assess(v).strong
                else ("unfamiliar" if det.assess(v).unfamiliar else "normal"),
            }
            for end, v in atk_vecs
        ]
        verdicts = [x for x in verdicts if x["verdict"] != "normal"]
        ids_alerts = [a for a in c.datasets.ids_alerts(ds) if a.src_ip == atk.ip]
        ids_s = [round((a.observed_at - t0).total_seconds(), 1) for a in ids_alerts]
        ranks = {"normal": 0, "unfamiliar": 1, "strong": 2}
        worst = "normal"
        for _, v in benign_vecs:
            verd = det.assess(v)
            level = "strong" if verd.strong else ("unfamiliar" if verd.unfamiliar else "normal")
            if ranks[level] > ranks[worst]:
                worst = level
        records.append(
            {
                "scenario": m.scenario.split(":", 1)[0].strip(),
                "dataset_id": ds,
                "purpose": m.purpose.value,
                "first_attack_flow_s": 0.0,
                "attack_verdicts": verdicts,
                "attack_ids_alert_s": ids_s,
                "benign_max_verdict": worst,
                "n_attack_vectors": len(atk_vecs),
                "n_benign_vectors": len(benign_vecs),
            }
        )
    Path(out).write_text(json.dumps(records, indent=1))
    print(json.dumps(records, indent=1))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:-1], sys.argv[-1])
