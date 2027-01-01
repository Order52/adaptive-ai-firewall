"""Session detector (ADR-056): learns people only, counts nothing twice, at most slows down."""

from __future__ import annotations

import json
import math
import random
import sys
from datetime import datetime, timedelta
from ipaddress import IPv4Address

import numpy as np
import pytest
from conftest import ROOT, T0

from afw.config import SafetyConfig
from afw.correlation.engine import CorrelationEngine
from afw.domain.events import AuthOutcome, HttpObservation
from afw.domain.features import FEATURE_NAMES, FeatureVector
from afw.domain.policy import PolicyKind, RateProfile
from afw.domain.risk import EvidenceCategory
from afw.ml.session import (
    FEATURE_ORDER,
    MAX_REQUESTS,
    MIN_REQUESTS,
    Navigation,
    SessionFinding,
    SessionModel,
    SessionTracker,
    session_row,
)
from afw.policy.decision import DecisionEngine

IP = IPv4Address("10.77.10.50")
MODEL = ROOT / "config" / "session_model.json"


def req(n: int, at: datetime, route: str, method: str = "GET", ip: IPv4Address = IP, **kw):
    values = {"path": route.replace("{car_id}", str(n % 9)), "status": 200} | kw
    return HttpObservation(
        event_id=f"e-{ip}-{n}",
        request_id=f"r-{ip}-{n}",
        app_id="rental",
        observed_at=at,
        client_ip=ip,
        method=method,
        route=route,
        **values,
    )


def person(start: datetime = T0, visits: int = 4, think: float = 3.0, **kw) -> list:
    """Home, list, two cars, log in, bookings, log out, at a human and uneven pace."""
    steps = [
        ("GET", "/"),
        ("GET", "/cars"),
        ("GET", "/cars/{car_id}"),
        ("GET", "/cars/{car_id}"),
        ("POST", "/login"),
        ("GET", "/bookings"),
        ("POST", "/logout"),
    ]
    out, at = [], start
    for i, (method, route) in enumerate(steps * visits):
        at += timedelta(seconds=think * (0.5 + (i * 7 % 5) / 3))
        out.append(req(i, at, route, method, **kw))
    return out


def scraper(n: int = 240, per_s: float = 6.0) -> list:
    return [
        req(i, T0 + timedelta(seconds=i / per_s), "/cars/{car_id}", path=f"/cars/{i % 40 + 1}")
        for i in range(n)
    ]


@pytest.fixture(scope="module")
def model() -> SessionModel:
    return SessionModel.from_json(json.loads(MODEL.read_text()))


def replay(model: SessionModel, obs: list) -> list[SessionFinding]:
    tracker = SessionTracker(model)
    out, at, rest = [], obs[0].observed_at, list(obs)
    while rest:
        at += timedelta(seconds=5)
        while rest and rest[0].observed_at <= at:
            tracker.add(rest.pop(0))
        out += tracker.judge(at).values()
    return out


# ------------------------------------------------------------------ the model
def test_a_person_is_left_alone_and_a_scraper_is_found(model):
    assert replay(model, person()) == []
    found = replay(model, scraper())
    assert found and found[0].independent
    assert found[0].drivers[0][0] in FEATURE_ORDER


def test_a_refused_booking_is_an_ordinary_mistake(model):
    """Version 1 flagged 34 legitimate users for exactly this step."""
    obs = []
    for i, o in enumerate(person()):
        obs.append(o)
        if o.route == "/bookings":
            at = o.observed_at + timedelta(seconds=2)
            obs.append(req(1000 + i, at, "/booking", "POST", status=422))
    assert replay(model, obs) == []


@pytest.mark.parametrize("habit", ["back_to_list", "refilter_list", "only_cars"])
def test_people_who_follow_no_script_are_left_alone(model, habit):
    """Version 2 passed its own protocol and still flagged every one of these visitors."""
    cars = "/cars/{car_id}"
    for seed in range(8):
        rng, at, route, obs = random.Random(seed), T0, "/", []
        for i in range(40):
            obs.append(req(i, at, route, path=route.replace("{car_id}", str(rng.randint(1, 40)))))
            at += timedelta(seconds=rng.lognormvariate(1.3, 0.6))
            back = cars if route == "/cars" else "/cars"
            route = {"back_to_list": back, "refilter_list": "/cars", "only_cars": cars}[habit]
        assert replay(model, obs) == []


def test_slower_calmer_and_more_successful_is_never_suspicious(model):
    assert float(model.score(model.median - 5 * model.scale)[0]) == 0.0


def test_one_odd_moment_is_not_enough(model):
    tracker = SessionTracker(model)
    for o in scraper(60):
        tracker.add(o)
    assert tracker.judge(T0 + timedelta(seconds=10)) == {}


def test_too_few_requests_claim_nothing(model):
    assert replay(model, scraper(MIN_REQUESTS - 1, per_s=1.0)) == []


def test_client_identity_and_waf_verdict_are_not_inputs(model):
    """Behaviour only: a new browser, bigger headers or the WAF's opinion change nothing."""
    plain = person()
    changed = [
        o.model_copy(
            update={
                "user_agent_hash": "x",
                "bytes_in": 9000,
                "waf_rule_ids": (913100,),
                "waf_anomaly_score": 20,
                "client_ip": IPv4Address("10.77.10.99"),
            }
        )
        for o in plain
    ]
    assert session_row(plain, model.nav) == session_row(changed, model.nav)


def test_evidence_others_already_counted_is_not_independent(model):
    refused = [
        o.model_copy(update={"status": 403, "waf_blocked": True, "waf_anomaly_score": 9})
        for o in scraper()
    ]
    found = replay(model, refused)
    assert found and not any(f.independent for f in found)
    guesses = [
        req(
            i,
            T0 + timedelta(seconds=i),
            "/login",
            "POST",
            status=401,
            auth_outcome=AuthOutcome.FAILURE,
            username_hash="u",
        )
        for i in range(60)
    ]
    found = replay(model, guesses)
    assert found and not any(f.independent for f in found)


def test_our_own_rate_limit_is_not_evidence_against_the_source(model):
    """A source we slow down collects 429s. They must not renew the limit that caused them."""
    limited = [
        o.model_copy(update={"status": 429} if i % 4 else {"reached_backend": True})
        for i, o in enumerate(person(visits=8))
    ]
    found = replay(model, limited)
    assert found and not any(f.independent for f in found)


def test_memory_is_bounded(model):
    tracker = SessionTracker(model, max_sources=50)
    for i in range(200):
        tracker.add(req(i, T0, "/", ip=IPv4Address(0x0A4D0A00 + i)))
    for o in scraper(MAX_REQUESTS * 2, per_s=100):
        tracker.add(o)
    assert len(tracker._recent) == 50 and len(tracker._recent[IP]) == MAX_REQUESTS
    tracker.judge(T0 + timedelta(seconds=5))
    assert len(tracker._previous) <= 50


def test_model_survives_json_and_refuses_what_it_cannot_use(model):
    d = json.loads(json.dumps(model.to_json()))
    again = SessionModel.from_json(d)
    row = np.array(session_row(scraper(), model.nav))
    assert float(again.score(row)[0]) == float(model.score(row)[0])
    for bad in (
        {"features": ["pace"]},
        {"format": 99},
        {"threshold": math.inf},
        {"threshold": 0},
        {"scale": [0.0] * len(FEATURE_ORDER)},
        {"median": [0.0]},
        {"session_s": "60"},
        {"visits": {"GET /": "many"}},
        {"visits": {}},
        {"refusals": {"GET /": 10**9}},
        {"session_s": True},
        {"session_s": 10**9},
        {"threshold": 1e9},
    ):
        with pytest.raises(ValueError):
            SessionModel.from_json({**d, **bad})


def test_navigation_prefers_known_pages_over_unknown_ones():
    nav = Navigation().fit([person(visits=30)])
    at = T0
    known = nav.surprise([req(1, at, "/"), req(2, at, "/cars")])
    rare = nav.surprise([req(1, at, "/"), req(2, at, "/bookings")])
    never = nav.surprise([req(1, at, "/"), req(2, at, "?/admin", status=404)])
    assert known < rare < never


def test_deployed_model_is_the_one_that_was_evaluated():
    frozen = ROOT / "artifacts/evidence/session-detector-2027-01-01/v3/model.json"
    assert json.loads(MODEL.read_text()) == json.loads(frozen.read_text())


# ------------------------------------------------------------------ what it may lead to
def window(**evidence: float) -> FeatureVector:
    return FeatureVector(
        app_id="rental",
        source_ip=IP,
        window_start=T0,
        window_end=T0 + timedelta(seconds=30),
        n_requests=60,
        values=dict.fromkeys(FEATURE_NAMES, 0.0),
        evidence=evidence,
    )


def finding(independent: bool = True, score: float = 9.0) -> SessionFinding:
    return SessionFinding(score, 3.44, (("repetition", 3.7), ("breadth", 2.5)), independent)


def decide(cfg, on: bool, session, accounts: int = 0, **evidence: float):
    cfg = cfg.model_copy(
        update={"safety": cfg.safety.model_copy(update={"session_rate_limit": on})}
    )
    ra = CorrelationEngine(cfg.risk).assess(window(**evidence), [], T0, session=session)
    return ra, DecisionEngine(cfg).decide(ra, 0, T0, accounts_behind=accounts)


def test_session_alone_limits_and_never_blocks_however_odd_it_gets(lab_cfg):
    for score in (4.0, 9.0, 500.0):
        ra, it = decide(lab_cfg, True, finding(score=score))
        assert ra.score == lab_cfg.risk.rate_limit
        assert ra.corroborating_categories == (EvidenceCategory.BEHAVIOR_ML,)
        assert it is not None and it.kind is PolicyKind.RATE_LIMIT
        assert it.rate_profile is RateProfile.MODERATE
        assert it.duration_s <= lab_cfg.safety.max_auto_duration_s


def test_switched_off_it_only_watches(lab_cfg):
    assert SafetyConfig.model_fields["session_rate_limit"].default is False
    _, it = decide(lab_cfg, False, finding())
    assert it is not None and it.kind is PolicyKind.WATCH


def test_a_shared_address_is_never_limited_on_its_session_alone(lab_cfg):
    n = lab_cfg.safety.shared_address_min_accounts
    _, it = decide(lab_cfg, True, finding(), accounts=n)
    assert it is not None and it.kind is PolicyKind.WATCH


@pytest.mark.parametrize("on,accounts", [(False, 0), (True, 3)])
@pytest.mark.parametrize("hits", [1.0, 3.0])
def test_when_it_may_not_act_it_changes_no_decision(lab_cfg, on, accounts, hits):
    """Switched off, or on a shared address, it must not tip a weak WAF hit over the line."""
    waf = {"waf_signal_requests": hits, "waf_blocked": hits - 1}
    _, without = decide(lab_cfg, on, None, accounts, **waf)
    _, with_it = decide(lab_cfg, on, finding(), accounts, **waf)
    assert with_it is None or with_it.kind is PolicyKind.WATCH
    assert without is None or without.kind is PolicyKind.WATCH


def test_a_finding_resting_on_refused_requests_adds_nothing(lab_cfg):
    for waf in ({}, {"waf_blocked": 1.0, "waf_signal_requests": 1.0}):
        without, _ = decide(lab_cfg, True, None, **waf)
        same, _ = decide(lab_cfg, True, finding(independent=False), **waf)
        assert same.score == without.score
        assert same.corroborating_categories == without.corroborating_categories
        assert any(e.category is EvidenceCategory.SESSION for e in same.evidence)  # still shown


def test_session_evidence_cannot_turn_a_limit_into_a_block(lab_cfg):
    waf = {"waf_blocked": 9.0, "waf_signal_requests": 9.0, "crs_xss": 5.0, "crs_rce": 2.0}
    ra, it = decide(lab_cfg, True, finding(), **waf)
    assert ra.score <= lab_cfg.risk.rate_limit
    assert it is not None and it.kind is PolicyKind.RATE_LIMIT


def test_odd_moments_hours_apart_do_not_add_up(model):
    tracker = SessionTracker(model)
    for hour in (0, 5):
        for o in scraper(60):
            tracker.add(o.model_copy(update={"observed_at": o.observed_at + timedelta(hours=hour)}))
        assert tracker.judge(T0 + timedelta(hours=hour, seconds=10)) == {}
    tracker.judge(T0 + timedelta(hours=6))
    assert not tracker._recent and not tracker._previous  # nothing kept about idle sources


def test_live_and_replay_judge_the_same(model):
    sys.path.insert(0, str(ROOT / "scripts" / "award"))
    from session_study import Source, flagged_after, sessions

    obs = scraper()
    rows = sessions(obs, model.nav, model.length_s)
    first = flagged_after(model, Source("d", str(IP), "attack", None, obs), rows)
    tracker, at, rest = SessionTracker(model), obs[0].observed_at, list(obs)
    while rest:
        at += timedelta(seconds=5)
        while rest and rest[0].observed_at < at:
            tracker.add(rest.pop(0))
        if tracker.judge(at):
            break
    assert first == (at - obs[0].observed_at).total_seconds()


def test_a_fault_in_it_never_stops_the_controller(settings, monkeypatch):
    from afw.container import build_container

    c = build_container(settings).controller
    assert c.sessions is not None and c.session_error is None
    monkeypatch.setattr(c.sessions, "judge", lambda now: 1 / 0)
    c.tick(T0)
    assert c.sessions is None and "fault" in str(c.session_error)


@pytest.mark.parametrize("on", [False, True])
def test_switched_off_the_controller_behaves_as_if_it_were_not_there(settings, lab_cfg, on):
    """Score, band, policies and stored rows: with the switch off, nothing may differ."""
    from afw.container import build_container

    def run(installed: bool, name: str) -> tuple[list, list]:
        box = build_container(settings.model_copy(update={"data_dir": settings.data_dir / name}))
        c = box.controller
        safety = c.cfg.safety.model_copy(update={"session_rate_limit": on})
        c.cfg = c.decisions.cfg = c.cfg.model_copy(update={"safety": safety})
        if not installed:
            c.sessions = None
        rest, at = scraper(), T0
        while rest:
            at += timedelta(seconds=5)
            while rest and rest[0].observed_at < at:
                c._accept(rest.pop(0))
            c.tick(at)
        seen = [(a.score, a.band, len(a.evidence)) for a in box.analysis.recent_assessments()]
        return seen, [p.kind for p in box.policy_service.repo.recent()]

    assert (run(True, "with") == run(False, "without")) is not on


def test_the_dashboard_has_words_for_every_feature():
    js = (ROOT / "src/afw/dashboard/static/live.js").read_text(encoding="utf-8")
    words = js.split("const SESSION_WORDS = {")[1].split("};")[0]
    assert [f for f in FEATURE_ORDER if f"{f}: " not in words] == []


def test_the_operator_sees_who_crossed_the_line_even_while_it_only_observes(settings):
    from afw.container import build_container

    c = build_container(settings).controller
    assert not c.cfg.safety.session_rate_limit
    rest, at = scraper(), T0
    while rest:
        at += timedelta(seconds=5)
        while rest and rest[0].observed_at < at:
            c._accept(rest.pop(0))
        c.tick(at)
    (seen,) = c.session_sightings.values()
    assert seen.source_ip == IP and seen.first_seen < seen.last_seen
    assert seen.strongest.score > c.sessions.model.threshold
    for i in range(300):  # bounded, newest kept
        c._remember_session(IPv4Address(0x0A4D0A00 + i), finding(), at)
    assert len(c.session_sightings) == 200 and IP not in c.session_sightings
