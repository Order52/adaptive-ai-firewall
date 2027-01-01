"""DriftMonitor: many independent users changing is drift; one source changing is not."""

from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace

import pytest
from conftest import T0

from afw.domain.adaptation import DriftSignal, FeedbackLabel
from afw.domain.features import FEATURE_NAMES
from afw.domain.risk import EvidenceCategory
from afw.profiling.adaptation import DriftConfig, DriftMonitor

STATS = SimpleNamespace(median=1.0, mad=0.1)


@pytest.fixture
def monitor() -> DriftMonitor:
    profile = SimpleNamespace(
        version=1,
        known_routes=lambda: {"/", "/cars"},
        provenance=SimpleNamespace(app_versions=("1.0.0",)),
        features=dict.fromkeys(FEATURE_NAMES, STATS),
    )
    return DriftMonitor(profile, DriftConfig(anomaly_rate_window=40))  # type: ignore[arg-type]


def see(m, src, *, routes=("/",), value=1.0, evidence=(), tainted=None, version="1.0.0", at=0):
    fv = SimpleNamespace(
        source_ip=f"10.77.20.{src}",
        app_versions=(version,),
        as_row=lambda: [value] * len(FEATURE_NAMES),
        window_end=T0 + timedelta(seconds=at),
    )
    ra = SimpleNamespace(evidence=[SimpleNamespace(category=c, points=20.0) for c in evidence])
    m.observe(fv, ra, set(routes), tainted)


def test_steady_traffic_reports_nothing(monitor):
    for i in range(60):
        see(monitor, i % 6)
    assert monitor.check("rental", T0) is None
    assert monitor.snapshot()["accepted_windows"] == 60


def test_a_new_page_needs_three_users_to_count_as_drift(monitor):
    see(monitor, 1, routes=["/reviews"])
    see(monitor, 2, routes=["/reviews"])
    assert monitor.check("rental", T0) is None
    see(monitor, 3, routes=["/reviews"])
    r = monitor.check("rental", T0)
    assert r is not None and r.signals == (DriftSignal.NEW_ENDPOINT,)
    assert (r.assessment, r.distinct_sources) == ("population", 3)
    # one report per cooldown, however often it is asked
    assert monitor.check("rental", T0 + timedelta(minutes=9)) is None
    assert monitor.check("rental", T0 + timedelta(minutes=11)) is not None


def test_a_new_app_version_is_reported(monitor):
    for src in range(3):
        see(monitor, src, version="2.0.0")
    r = monitor.check("rental", T0)
    assert r is not None and DriftSignal.APP_VERSION_CHANGE in r.signals


def test_one_noisy_source_is_concentrated_not_population_drift(monitor):
    for i in range(40):
        see(monitor, i % 6)
    for _ in range(20):
        see(monitor, 99, evidence=[EvidenceCategory.BEHAVIOR_ML])
    r = monitor.check("rental", T0)
    assert r is not None and r.assessment == "concentrated"
    assert r.details["anomaly_max_source_share"] == 1.0


def test_a_sustained_shift_across_users_is_reported(monitor):
    for i in range(200):
        see(monitor, i % 6, value=1.0, at=i)
    for i in range(200):
        see(monitor, i % 6, value=3.0, at=200 + i)
    r = monitor.check("rental", T0 + timedelta(seconds=400))
    assert r is not None and DriftSignal.FEATURE_SHIFT in r.signals
    assert r.details["shift_req_rate"] > 2


def test_attack_evidence_and_tainted_sources_never_enter_the_stream(monitor):
    for src in range(5):
        see(monitor, src, routes=["/admin"], evidence=[EvidenceCategory.WAF])
        see(monitor, src, routes=["/admin"], tainted="policy:rate_limit")
    snap = monitor.snapshot()
    assert snap["accepted_windows"] == 0 and snap["new_routes"] == {}
    assert snap["rejected"] == {"negative_evidence": 5, "tainted:policy:rate_limit": 5}
    assert monitor.check("rental", T0) is None


def test_repeated_false_positive_feedback_is_a_signal(monitor):
    monitor.note_feedback(FeedbackLabel.TRUE_POSITIVE)
    for _ in range(3):
        assert monitor.check("rental", T0) is None
        monitor.note_feedback(FeedbackLabel.FALSE_POSITIVE)
    r = monitor.check("rental", T0)
    assert r is not None and r.signals == (DriftSignal.FP_RATE_RISE,)
