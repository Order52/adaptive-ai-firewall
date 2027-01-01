"""Network-family detection gates N1 to N3 (`docs/engineering/NET_FAMILY_GATE_PROPOSAL.md`,
approved by the owner 2026-12-07, before any run they judge).

Input is one record per test run, written by the team from `GET /api/network` and the run
journal during the run (never from controller predictions after the fact):

    {"scenario": "net-ssh-guessing", "purpose": "test",
     "first_attack_flow_s": 0.0,                       # run clock, seconds
     "attack_verdicts": [{"t_s": 41.0, "verdict": "unfamiliar"}],   # shadow verdicts, attack source
     "attack_ids_alert_s": [35.0],                     # IDS alert times for the attack source
     "benign_max_verdict": "normal"}                   # worst verdict of any benign source

Thresholds are fixed here and are not read from the input. Fewer than 3 test runs of a family
is NOT_RUN. Nothing here generates traffic or creates evidence.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

NET_FAMILIES = ("net-portscan", "net-ssh-guessing")
MIN_TEST_RUNS = 3
MIN_RUNS_PASSING = 2
LATENCY_MAX_S = 180.0
_SEEN = {"unfamiliar", "strong"}
_RANK = {"normal": 0, "unfamiliar": 1, "strong": 2}


def _seen_at(run: Mapping[str, Any]) -> float | None:
    """Earliest time the attack source was seen by the shadow detector or the IDS."""
    times = [v["t_s"] for v in run.get("attack_verdicts", []) if v.get("verdict") in _SEEN]
    times += list(run.get("attack_ids_alert_s", []))
    return min(times) if times else None


def _gate(gid: str, status: str, detail: str) -> dict[str, str]:
    return {"gate": gid, "status": status, "detail": detail}


def _family(scn: str, runs: Sequence[Mapping[str, Any]]) -> list[dict[str, str]]:
    if len(runs) < MIN_TEST_RUNS:
        why = f"{len(runs)} test run(s), need {MIN_TEST_RUNS}"
        return [_gate(f"{scn}:{g}", "NOT_RUN", why) for g in ("N1 seen", "N2 speed", "N3 harm")]
    seen = [_seen_at(r) for r in runs]
    n1 = sum(1 for s in seen if s is not None)
    lat = [
        None if s is None else round(s - float(r["first_attack_flow_s"]), 1)
        for s, r in zip(seen, runs, strict=True)
    ]
    n2 = sum(1 for v in lat if v is not None and v <= LATENCY_MAX_S)
    harm = [r.get("benign_max_verdict", "normal") for r in runs]
    ok3 = all(_RANK.get(h, 99) <= _RANK["unfamiliar"] for h in harm)
    return [
        _gate(f"{scn}:N1 seen", "PASS" if n1 >= MIN_RUNS_PASSING else "FAIL",
              f"{n1}/{len(runs)} runs saw the attack source (need {MIN_RUNS_PASSING})"),
        _gate(f"{scn}:N2 speed", "PASS" if n2 >= MIN_RUNS_PASSING else "FAIL",
              f"{n2}/{len(runs)} runs within {LATENCY_MAX_S:.0f} s; per run {lat}"),
        _gate(f"{scn}:N3 harm", "PASS" if ok3 else "FAIL",
              f"worst benign verdict per run {harm} (max allowed: unfamiliar)"),
    ]  # fmt: skip


def net_scorecard(runs: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    gates: list[dict[str, str]] = []
    for scn in NET_FAMILIES:
        mine = [r for r in runs if r.get("scenario") == scn and r.get("purpose") == "test"]
        gates += _family(scn, mine)
    statuses = {g["status"] for g in gates}
    overall = "FAIL" if "FAIL" in statuses else ("NOT_RUN" if "NOT_RUN" in statuses else "PASS")
    return {"overall": overall, "gates": gates}
