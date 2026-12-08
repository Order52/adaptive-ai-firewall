"""N1 to N3 on hand-made records: fixtures for the judging code, not attack evidence."""

from __future__ import annotations

from afw.ml.net_scorecard import net_scorecard


def _run(scn="net-ssh-guessing", t=40.0, benign="normal", purpose="test"):
    return {
        "scenario": scn,
        "purpose": purpose,
        "first_attack_flow_s": 10.0,
        "attack_verdicts": [] if t is None else [{"t_s": t, "verdict": "unfamiliar"}],
        "attack_ids_alert_s": [],
        "benign_max_verdict": benign,
    }


def _status(res, gate):
    return next(g["status"] for g in res["gates"] if g["gate"] == gate)


def test_fewer_than_three_runs_is_not_run():
    res = net_scorecard([_run(), _run()])
    assert res["overall"] == "NOT_RUN"
    assert _status(res, "net-ssh-guessing:N1 seen") == "NOT_RUN"


def test_three_good_runs_pass_that_family():
    res = net_scorecard([_run(), _run(), _run()])
    assert [_status(res, f"net-ssh-guessing:{g}") for g in ("N1 seen", "N2 speed", "N3 harm")] == [
        "PASS"
    ] * 3


def test_unseen_attack_fails_n1_and_slow_fails_n2():
    res = net_scorecard([_run(t=None), _run(t=None), _run()])
    assert _status(res, "net-ssh-guessing:N1 seen") == "FAIL"
    res = net_scorecard([_run(t=400.0), _run(t=500.0), _run(t=20.0)])
    assert _status(res, "net-ssh-guessing:N1 seen") == "PASS"
    assert _status(res, "net-ssh-guessing:N2 speed") == "FAIL"


def test_strong_verdict_on_a_legitimate_source_fails_n3():
    res = net_scorecard([_run(), _run(benign="strong"), _run()])
    assert _status(res, "net-ssh-guessing:N3 harm") == "FAIL"
    assert res["overall"] == "FAIL"


def test_only_test_purpose_counts():
    res = net_scorecard([_run(), _run(), _run(purpose="validation")])
    assert _status(res, "net-ssh-guessing:N1 seen") == "NOT_RUN"
