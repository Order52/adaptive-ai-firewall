"""What must hold when devices, storage, clock or controller misbehave (ADR-057)."""

from __future__ import annotations

import threading
import time
from datetime import timedelta
from ipaddress import IPv4Address

import pytest
from conftest import T0
from test_policy import ATTACKER, intent
from test_waf_helper_login import EMPTY, helper  # noqa: F401 - fixture

from afw.domain.policy import OperatingMode, PolicyKind, PolicyOrigin, PolicyState, RateProfile
from afw.enforcement.memory import MemoryBackend, MemoryProbe
from afw.persistence.db import make_engine, upgrade
from afw.persistence.repositories import (
    SqlAuditLog,
    SqlPolicyRepository,
    SqlSettingsRepository,
)
from afw.policy.service import INTERIM, PolicyError, PolicyService
from afw.policy.validator import PolicyValidator

S = PolicyState
K = PolicyKind
IP = IPv4Address(ATTACKER)
ONLY_FW = frozenset({K.SOURCE_BLOCK, K.GEO_BLOCK})
ONLY_WAF = frozenset({K.WAF_DENY, K.RATE_LIMIT, K.LOGIN_CONTROL, K.HTTP_CONTRACT})


@pytest.fixture
def two(lab_cfg, clock, tmp_path):
    """The service with two devices, as in the lab."""
    url = f"sqlite:///{tmp_path}/p.sqlite3"
    upgrade(url)
    engine = make_engine(url)
    fw = MemoryBackend(name="fw", handles=ONLY_FW)
    waf = MemoryBackend(name="waf", handles=ONLY_WAF)
    svc = PolicyService(
        repo=SqlPolicyRepository(engine),
        validator=PolicyValidator(lab_cfg),
        backends=[fw, waf],
        settings=SqlSettingsRepository(engine, OperatingMode.AUTO),
        audit=SqlAuditLog(engine),
        probe=MemoryProbe(fw),
        clock=clock,
    )
    svc.reconcile()
    return svc, fw, waf


# ------------------------------------------------------------------ devices
def test_a_silent_waf_does_not_stop_the_firewalls_heartbeat(two):
    svc, fw, waf = two
    assert svc.submit(intent()).state is S.ENFORCED
    waf.unreachable, beats = True, (fw.heartbeats, waf.heartbeats)
    svc.reconcile()
    assert (fw.heartbeats, waf.heartbeats) == (beats[0] + 1, beats[1])
    assert svc.repo.recent()[0].state is S.ENFORCED


def test_after_a_restart_each_device_is_used_as_soon_as_it_answers(two, lab_cfg):
    old, fw, waf = two
    waf.unreachable = True
    svc = PolicyService(
        old.repo, old.validator, [fw, waf], old.settings, old.audit, old.probe, old.clock
    )
    svc.reconcile()
    assert not svc.reconciled_since_start
    assert svc.ready_for(K.SOURCE_BLOCK) and not svc.ready_for(K.RATE_LIMIT)


def test_a_block_put_back_also_cuts_connections_opened_in_the_gap(two):
    svc, fw, _ = two
    svc.submit(intent())
    fw.killed.clear()
    fw.state = type(fw.state)()  # the firewall rebooted
    svc.reconcile()
    assert IP in fw.state.blocked_sources and fw.killed == [IP]


def test_a_slow_device_does_not_hold_up_decisions(two):
    svc, fw, _ = two
    svc.background = True
    entered, release, real = threading.Event(), threading.Event(), fw.reconcile

    def slow(desired):
        entered.set()
        release.wait(10)
        return real(desired)

    fw.reconcile = slow
    th = threading.Thread(target=svc.reconcile)
    th.start()
    entered.wait(5)
    t = time.perf_counter()
    block = svc.submit(intent())
    watch = svc.submit(intent("10.77.10.50", K.WATCH, 600))
    assert time.perf_counter() - t < 1.0
    assert watch.state is S.ENFORCED  # no device involved
    assert block.state is S.APPLYING and svc.wake.is_set()
    release.set()
    th.join(10)
    # the cycle under way had not been asked to apply it, so it must not claim to have
    assert svc.repo.get(block.policy_id).state is S.APPLYING and fw.killed == []
    svc.reconcile()
    assert svc.repo.get(block.policy_id).state is S.ENFORCED


def test_a_revocation_during_a_cycle_is_not_confirmed_by_that_cycle(two):
    svc, fw, _ = two
    p = svc.submit(intent())
    real = fw.observe

    def revoke_meanwhile():
        fw.observe = real
        with svc._lock:
            q = svc.repo.get(p.policy_id).with_state(S.ROLLBACK_PENDING, "person", svc.clock(), "")
            svc.repo.save(q)
        return real()

    fw.observe = revoke_meanwhile
    svc.reconcile()
    assert svc.repo.get(p.policy_id).state is S.ROLLBACK_PENDING  # still on the device
    svc.reconcile()
    assert svc.repo.get(p.policy_id).state is S.ROLLED_BACK and not fw.state.blocked_sources


def test_a_person_can_revoke_or_extend_a_block_that_is_just_being_applied(two):
    svc, fw, _ = two
    svc.background = True
    first, second = svc.submit(intent()), svc.submit(intent("10.77.10.50"))
    assert first.state is second.state is S.APPLYING
    assert svc.revoke(first.policy_id, "person").state is S.ROLLED_BACK
    assert fw.state.blocked_sources == {IPv4Address("10.77.10.50")}
    third = svc.submit(intent("10.77.10.51"))
    longer = svc.submit(intent("10.77.10.51", duration=900, origin=PolicyOrigin.OPERATOR))
    assert longer.policy_id != third.policy_id and longer.state is S.ENFORCED


def test_a_slow_probe_does_not_hold_up_decisions_either(two):
    svc, _, _ = two
    entered, release = threading.Event(), threading.Event()

    def slow(source):
        entered.set()
        release.wait(10)
        return True

    svc.probe.source_blocked = slow
    svc.background = True
    svc.submit(intent())
    th = threading.Thread(target=svc.reconcile)
    th.start()
    entered.wait(5)
    t = time.perf_counter()
    svc.submit(intent("10.77.10.50"))
    assert time.perf_counter() - t < 1.0
    release.set()
    th.join(10)


# ------------------------------------------------------------------ storage and clock
def test_a_full_disk_does_not_keep_a_block_in_force(two, clock, monkeypatch):
    svc, fw, _ = two
    svc.submit(intent())
    beats = fw.heartbeats

    def full(policy):
        raise OSError("disk full")

    with monkeypatch.context() as m:
        m.setattr(svc.repo, "save", full)
        clock.advance(121)
        svc.reconcile()
        assert fw.state.blocked_sources == frozenset()
        assert fw.heartbeats == beats + 1
        assert svc.bookkeeping_error and "OSError" in svc.bookkeeping_error
    svc.reconcile()
    svc.reconcile()
    assert svc.bookkeeping_error is None and svc.repo.recent()[0].state is S.EXPIRED


def test_a_clock_set_back_does_not_prolong_a_block(two, clock, monkeypatch):
    svc, fw, _ = two
    mono = [1000.0]
    monkeypatch.setattr("afw.policy.service.time.monotonic", lambda: mono[0])
    svc.submit(intent())
    clock.advance(-3600)
    mono[0] += 100
    svc.reconcile()
    assert fw.state.blocked_sources
    mono[0] += 21
    svc.reconcile()
    assert not fw.state.blocked_sources


def test_a_clock_set_back_does_not_hold_the_action_limit_shut(lab_cfg, clock):
    v = PolicyValidator(lab_cfg)
    for _ in range(lab_cfg.safety.max_auto_actions_per_minute):
        v.record_auto(T0)

    def auto(at):
        return v.validate(intent(), OperatingMode.AUTO, 0, at).auto_eligible

    back = T0 - timedelta(hours=1)
    assert not auto(back)
    assert auto(back + timedelta(seconds=61))


def test_analysis_goes_on_after_the_clock_is_set_back(settings):
    from test_session_detector import scraper

    from afw.container import build_container

    c = build_container(settings).controller
    c.tick(T0 + timedelta(hours=1))
    for o in scraper(60):
        c._accept(o)
    seen = c.tick(T0)  # noticed here: windows start again
    for o in scraper(60):
        c._accept(o.model_copy(update={"event_id": "x" + o.event_id}))
    seen += c.tick(T0 + timedelta(seconds=10))
    assert seen


# ------------------------------------------------------------------ proposals
def test_a_repeat_offender_is_blocked_while_the_longer_block_waits(two, clock):
    svc, fw, _ = two
    p = svc.submit(intent(duration=480, level=2))
    assert p.state is S.PENDING_APPROVAL and p.intent.duration_s == 480
    (interim,) = svc.active()
    assert svc.repo.get(p.policy_id).state is S.PENDING_APPROVAL  # still there for a person
    assert interim.state is S.ENFORCED and interim.intent.duration_s == 300
    assert INTERIM in interim.intent.reason_codes and IP in fw.state.blocked_sources
    assert svc.submit(intent(duration=480, level=2)).policy_id == p.policy_id  # no pile-up
    clock.advance(301)
    svc.reconcile()
    svc.reconcile()
    assert not fw.state.blocked_sources
    assert not svc.has_active(IP, {K.SOURCE_BLOCK})  # so it is decided again, on fresh evidence
    svc.submit(intent(duration=960, level=3))
    assert IP in fw.state.blocked_sources
    assert len(svc.repo.in_states(frozenset({S.PENDING_APPROVAL}))) == 1


@pytest.mark.parametrize("how", ["reject", "revoke"])
def test_a_persons_no_also_ends_the_block_that_stood_in(two, clock, how):
    svc, fw, _ = two
    p = svc.submit(intent(duration=480, level=2))
    assert fw.state.blocked_sources
    assert getattr(svc, how)(p.policy_id, "person", "false alarm").state is S.REJECTED
    assert not fw.state.blocked_sources and not svc.active()
    clock.advance(10)
    again = svc.submit(intent(duration=480, level=2))
    assert again.state is S.PENDING_APPROVAL and not fw.state.blocked_sources


def test_an_approved_block_outlives_the_one_that_stood_in(two, clock):
    svc, fw, _ = two
    p = svc.submit(intent(duration=480, level=2))
    assert svc.approve(p.policy_id, "person").state is S.ENFORCED
    clock.advance(301)
    svc.reconcile()
    svc.reconcile()
    assert [q.policy_id for q in svc.active()] == [p.policy_id] and IP in fw.state.blocked_sources
    clock.advance(180)
    svc.reconcile()
    svc.reconcile()
    assert not svc.active() and not fw.state.blocked_sources


def test_no_interim_block_for_what_the_ai_may_not_do_alone(two):
    svc, fw, _ = two
    svc.submit(intent(duration=480, level=2), degraded=True)
    from afw.policy.response import SHARED_ADDRESS_GUARD

    shared = (SHARED_ADDRESS_GUARD,)
    svc.submit(intent("10.77.10.60", duration=480, level=2, reason_codes=shared))
    svc.settings.set_mode(OperatingMode.ASSISTED, "test")
    svc.submit(intent("10.77.10.61", duration=480, level=2))
    assert svc.active() == [] and not fw.state.blocked_sources


def test_attacker_eleven_is_blocked_when_the_minute_is_over(two, clock):
    svc, fw, _ = two
    ips = [f"10.77.10.{100 + i}" for i in range(11)]
    for ip in ips:
        last = svc.submit(intent(ip))
    assert last.state is S.PENDING_APPROVAL and len(fw.state.blocked_sources) == 10
    clock.advance(61)
    now = svc.submit(intent(ips[-1]))
    assert now.state is S.ENFORCED and IPv4Address(ips[-1]) in fw.state.blocked_sources
    assert svc.repo.get(last.policy_id).state is S.SUPERSEDED


def test_at_the_active_limit_refusals_do_not_pile_up_and_a_proposal_survives(two, clock):
    svc, _, _ = two
    waiting = svc.submit(intent("10.77.10.9", duration=480, level=2), degraded=True)
    svc.validator.cfg.safety.__dict__["max_active_policies"] = 0
    try:
        for _ in range(20):
            refused = svc.submit(intent())
            clock.advance(5)
        assert refused.state is S.REJECTED
        assert sum(p.state is S.REJECTED for p in svc.repo.recent()) == 1
        with pytest.raises(PolicyError, match="stays pending"):
            svc.approve(waiting.policy_id, "person")
        assert svc.repo.get(waiting.policy_id).state is S.PENDING_APPROVAL
    finally:
        svc.validator.cfg.safety.__dict__["max_active_policies"] = 100
    assert svc.approve(waiting.policy_id, "person").state is S.ENFORCED
    assert svc.repo.purge_rejected_before(clock() + timedelta(seconds=1)) == 1


def test_a_login_control_that_was_only_proposed_is_no_earlier_offence(two, clock):
    svc, _, _ = two
    login = {"kind": K.LOGIN_CONTROL, "rate_profile": RateProfile.LOGIN_THROTTLE}
    svc.settings.set_mode(OperatingMode.MONITOR, "test")
    svc.submit(intent(**login))
    clock.advance(121)
    svc.reconcile()
    svc.settings.set_mode(OperatingMode.AUTO, "test")
    assert svc.login_controls_of(IP, clock()) == (None, None, 0)
    assert svc.submit(intent(**login)).state is S.ENFORCED
    clock.advance(121)
    svc.reconcile()
    svc.reconcile()
    assert svc.login_controls_of(IP, clock())[2] == 1


# ------------------------------------------------------------------ WAF without its controller
def test_the_waf_drops_restrictions_when_the_controller_is_gone(helper, monkeypatch):  # noqa: F811
    contract = {"route": "/login", "revision": 3}
    held = EMPTY | {
        "denied_sources": [ATTACKER],
        "rate_limited": {"10.77.10.9": "strict"},
        "login_controls": {"10.77.10.8": "deny"},
        "contracts": [contract],
    }
    applied = []
    monkeypatch.setattr(helper, "load_state", lambda: {"revision": 5, "desired": held})
    monkeypatch.setattr(helper, "apply", lambda d: (applied.append(d), (200, {}))[1])
    monkeypatch.setattr(helper, "last_put", 1000.0)
    assert not helper.end_lease(1000.0 + helper.LEASE_S) and not applied
    assert helper.end_lease(1001.0 + helper.LEASE_S)
    assert applied == [EMPTY | {"contracts": [contract]}]
    held = EMPTY | {"contracts": [contract]}
    assert not helper.end_lease(9999.0) and len(applied) == 1  # nothing left to drop


def test_readiness_tells_when_a_loop_has_stopped(settings):
    from afw.api.ops import CYCLE_MAX_AGE_S, readiness
    from afw.container import build_container

    c = build_container(settings)
    assert "reconciliation_running" not in readiness(c)["checks"]  # not started: nothing to say
    c.policy_service.background = True
    c.policy_service.reconcile()
    c.controller.tick(T0)
    assert readiness(c)["checks"]["reconciliation_running"]["ok"]
    assert readiness(c)["checks"]["traffic_analysis_running"]["ok"]
    c.policy_service.last_cycle -= CYCLE_MAX_AGE_S + 1
    assert not readiness(c)["checks"]["reconciliation_running"]["ok"]


def test_tokens_about_to_expire_are_visible(tmp_path):
    from afw.api.auth import TokenStore, write_entries

    _, short = TokenStore.issue("dashboard", "admin", ttl_days=7, now=T0)
    _, endless = TokenStore.issue("old", "viewer")
    write_entries(tmp_path / "tokens.yaml", [short, endless])
    store = TokenStore(tmp_path / "tokens.yaml")
    assert store.days_left(T0) == {"dashboard": 7}
    assert store.days_left(T0 + timedelta(days=9)) == {"dashboard": -2}
