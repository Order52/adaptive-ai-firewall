"""What must hold when devices, storage, clock or controller misbehave (ADR-057)."""

from __future__ import annotations

import itertools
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


def test_after_a_restart_with_the_clock_set_back_a_block_ends_within_its_duration(
    two, clock, monkeypatch
):
    old, fw, waf = two
    mono = [1000.0]
    monkeypatch.setattr("afw.policy.service.time.monotonic", lambda: mono[0])
    old.submit(intent())
    clock.advance(-3600)
    svc = PolicyService(
        old.repo, old.validator, [fw, waf], old.settings, old.audit, old.probe, old.clock
    )
    svc.reconcile()
    assert fw.state.blocked_sources
    mono[0] += 121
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


# ------------------------------------------------------------------ a person's no
def long():
    return intent(duration=480, level=2)


def decide(svc, clock, what, after=5):
    """What the controller does at its next decision."""
    clock.advance(after)
    if not svc.has_active(IP, {K.SOURCE_BLOCK}):
        svc.submit(what)


def test_revoking_an_approved_block_ends_the_one_that_stood_in_too(two, clock):
    svc, fw, _ = two
    p = svc.submit(long())
    svc.approve(p.policy_id, "person")
    assert svc.revoke(p.policy_id, "person", "false alarm").state is S.ROLLED_BACK
    assert not fw.state.blocked_sources
    decide(svc, clock, long())
    assert not fw.state.blocked_sources


def test_a_block_a_person_ended_is_only_proposed_again(two, clock):
    svc, fw, _ = two
    first = svc.submit(intent())
    svc.revoke(first.policy_id, "person")
    decide(svc, clock, intent())
    assert not fw.state.blocked_sources
    (waiting,) = svc.repo.in_states(frozenset({S.PENDING_APPROVAL}))  # still visible to a person
    assert svc.approve(waiting.policy_id, "person").state is S.ENFORCED


def test_a_refusal_holds_for_shorter_blocks_and_then_wears_off(two, clock, monkeypatch):
    svc, fw, _ = two
    mono = [1000.0]
    monkeypatch.setattr("afw.policy.service.time.monotonic", lambda: mono[0])
    p = svc.submit(long())
    svc.reject(p.policy_id, "person", "no")
    decide(svc, clock, long())
    decide(svc, clock, intent(duration=240, level=1))
    decide(svc, clock, intent())
    assert not fw.state.blocked_sources
    svc.submit(intent("10.77.10.50"))  # another source is another matter
    assert fw.state.blocked_sources == {IPv4Address("10.77.10.50")}
    mono[0] += 15 * 60
    decide(svc, clock, intent(), after=15 * 60)
    assert IP in fw.state.blocked_sources


def test_a_refusal_ends_a_block_the_device_had_refused_at_first(two, clock):
    svc, fw, _ = two
    fw.fail_next = 1
    p = svc.submit(long())
    svc.reject(p.policy_id, "person", "no")
    for _ in range(3):
        clock.advance(5)
        svc.reconcile()
    assert not fw.state.blocked_sources and not svc.active()


@pytest.mark.parametrize("how", ["reject", "revoke"])
def test_a_refusal_ends_a_block_that_is_just_being_applied(two, how):
    svc, fw, _ = two
    svc.background = True  # nothing has been applied yet when the person answers
    p = svc.submit(long())
    svc._settle = lambda: None  # as if it had been submitted a moment after this step
    assert getattr(svc, how)(p.policy_id, "person", "no").state is S.REJECTED
    svc.reconcile()
    assert not fw.state.blocked_sources and not svc.active()


def test_a_cycle_does_not_overwrite_what_a_person_did_meanwhile(two):
    svc, _, _ = two
    svc.background = True
    p = svc.submit(intent())

    def revoked_during_the_probe(source):
        q = svc.repo.get(p.policy_id).with_state(S.ROLLBACK_PENDING, "person", svc.clock(), "")
        svc.repo.save(q)
        return True

    svc.probe.source_blocked = revoked_during_the_probe
    svc.reconcile()
    assert svc.repo.get(p.policy_id).state is S.ROLLBACK_PENDING


def test_refusing_a_rate_limit_leaves_the_block_alone(two, clock):
    svc, fw, _ = two
    svc.submit(long())
    limit = {"kind": K.RATE_LIMIT, "rate_profile": RateProfile.STRICT}
    p = svc.submit(intent(**limit), degraded=True)
    assert svc.reject(p.policy_id, "person", "no").state is S.REJECTED
    assert IP in fw.state.blocked_sources
    decide(svc, clock, long(), after=301)
    svc.reconcile()
    decide(svc, clock, long())
    assert IP in fw.state.blocked_sources


@pytest.mark.parametrize("step", [-3600, 3600])
def test_a_clock_step_does_not_cancel_a_refusal(two, clock, step):
    svc, fw, _ = two
    svc.reject(svc.submit(long()).policy_id, "person", "no")
    decide(svc, clock, intent(), after=step)
    assert not fw.state.blocked_sources


def test_a_refusal_survives_a_restart(two, clock):
    old, fw, waf = two
    old.revoke(old.submit(intent()).policy_id, "person")
    svc = PolicyService(
        old.repo, old.validator, [fw, waf], old.settings, old.audit, old.probe, old.clock
    )
    svc.reconcile()
    decide(svc, clock, intent())
    assert not fw.state.blocked_sources


def test_asking_for_a_block_ends_an_earlier_refusal(two, clock):
    svc, fw, _ = two
    svc.revoke(svc.submit(intent()).policy_id, "person")
    svc.submit(intent(duration=60, origin=PolicyOrigin.OPERATOR))
    clock.advance(61)
    svc.reconcile()
    svc.reconcile()
    assert not fw.state.blocked_sources
    decide(svc, clock, intent())
    assert IP in fw.state.blocked_sources


def test_withdrawing_a_monitor_record_is_a_refusal_too(two, clock):
    svc, fw, _ = two
    svc.settings.set_mode(OperatingMode.MONITOR, "test")
    svc.revoke(svc.submit(intent()).policy_id, "person")
    svc.settings.set_mode(OperatingMode.AUTO, "test")
    decide(svc, clock, intent())
    assert not fw.state.blocked_sources


# ------------------------------------------------------------------ probes
def test_an_outage_during_the_probes_is_not_taken_for_a_block(two):
    svc, _, _ = two
    svc.background = True
    first, second = svc.submit(intent()), svc.submit(intent("10.77.10.50"))
    up = iter([True, False])
    svc.probe.source_blocked = lambda source: True
    svc.probe.legitimate_ok = lambda: next(up)
    svc.reconcile()
    states = {svc.repo.get(p.policy_id).state for p in (first, second)}
    assert states == {S.ENFORCED, S.APPLIED_UNVERIFIED}


@pytest.mark.parametrize("blocks", [5, 20])
def test_silent_probe_agents_do_not_stop_the_heartbeat(two, clock, monkeypatch, blocks):
    svc, fw, _ = two
    mono, beats = [1000.0], []
    monkeypatch.setattr("afw.policy.service.time.monotonic", lambda: mono[0])

    def silent(*_):
        mono[0] += 6

    svc.probe.source_blocked = svc.probe.legitimate_ok = silent
    fw.heartbeat = lambda: beats.append(mono[0])
    svc.background = True
    asked = set()
    for i in range(blocks):
        if i == 10:
            clock.advance(61)
        asked.add(svc.submit(intent(f"10.77.10.{100 + i}", duration=300)).policy_id)
    for _ in range(12):
        svc.reconcile()
        mono[0] += 5
    assert max(b - a for a, b in itertools.pairwise(beats)) <= 30
    assert all(svc._probed[i] > 0 for i in asked)  # each gets its turn


# ------------------------------------------------------------------ WAF without its controller
CONTRACT = {
    "type": "contract",
    "route": "/login",
    "allowed_methods": ["POST"],
    "allowed_content_types": [],
    "max_body_bytes": 1000,
    "revision": 1,
}
DENY = EMPTY | {"denied_sources": [ATTACKER], "contracts": [CONTRACT]}


@pytest.fixture
def waf_helper(helper, tmp_path, monkeypatch):  # noqa: F811
    """The real helper, with nginx and its self-test replaced."""
    import subprocess

    monkeypatch.setattr(helper, "POLICY_DIR", tmp_path / "policy")
    monkeypatch.setattr(helper, "STATE_FILE", tmp_path / "state.json")
    monkeypatch.setattr(helper, "docker", lambda *a: subprocess.CompletedProcess(a, 0, "", ""))
    monkeypatch.setattr(helper, "backend_ok", lambda: True)
    monkeypatch.setattr(helper, "selftest", lambda rev: {"revision_active": True})
    monkeypatch.setattr(helper, "last_put", 1000.0)
    helper.ensure_initial()
    return helper


def denies(h) -> bool:
    return f"{ATTACKER}/32 1;" in (h.POLICY_DIR / "http.conf").read_text()


def test_the_waf_drops_restrictions_when_the_controller_is_gone(waf_helper):
    h = waf_helper
    assert h.apply(h.validate(DENY))[0] == 200 and denies(h)
    assert not h.end_lease(1000.0 + h.LEASE_S) and denies(h)
    assert h.end_lease(1001.0 + h.LEASE_S) and not denies(h)
    desired = h.load_state()["desired"]
    assert desired["denied_sources"] == [] and desired["contracts"][0]["route"] == "/login"
    assert not h.end_lease(9999.0)  # nothing left to drop


def test_the_lease_also_ends_what_was_never_confirmed(waf_helper, monkeypatch):
    h = waf_helper
    h.apply(h.validate(EMPTY))
    with monkeypatch.context() as m:
        m.setattr(h, "selftest", lambda rev: {"revision_active": False})
        assert h.apply(h.validate(DENY))[0] == 500
    assert denies(h)
    assert h.end_lease(9999.0) and not denies(h)


def test_a_late_confirmation_is_remembered(waf_helper, monkeypatch):
    h = waf_helper
    with monkeypatch.context() as m:
        m.setattr(h, "selftest", lambda rev: {"revision_active": False})
        h.apply(h.validate(EMPTY))
    assert not h.load_state()["confirmed"]
    assert h.apply(h.validate(EMPTY)) == (200, {"ok": True, "revision": 1, "changed": False})
    assert h.load_state()["confirmed"] and not h.end_lease(9999.0)


def test_a_damaged_state_file_does_not_keep_a_restriction(waf_helper):
    h = waf_helper
    h.apply(h.validate(DENY))
    h.STATE_FILE.write_text("")
    assert h.end_lease(9999.0) and not denies(h)
    assert h.load_state()["confirmed"]


def test_a_refused_configuration_leaves_the_stored_state_as_it_was(waf_helper, monkeypatch):
    import subprocess

    h = waf_helper
    h.apply(h.validate(DENY))
    before = h.load_state()
    monkeypatch.setattr(h, "docker", lambda *a: subprocess.CompletedProcess(a, 1, "", "bad"))
    assert h.apply(h.validate(EMPTY))[0] == 422
    assert h.load_state() == before and denies(h)


def test_a_returning_controller_is_not_overwritten_by_the_lease(waf_helper, monkeypatch):
    h = waf_helper
    h.apply(h.validate(DENY))
    real, entered, puts = h.load_state, threading.Event(), []

    def put():  # what the PUT handler does
        entered.wait(5)
        with h.LOCK:
            h.last_put = 9999.0
            puts.append(h.apply(h.validate(DENY))[0])

    def slow():
        st = real()
        entered.set()
        time.sleep(0.1)
        return st

    th = threading.Thread(target=put)
    th.start()
    monkeypatch.setattr(h, "load_state", slow)
    h.end_lease(9999.0)
    th.join(5)
    assert puts == [200] and denies(h)
    assert not h.end_lease(9999.0) and denies(h)


def test_every_put_renews_the_lease(waf_helper):
    import io
    import json

    h = waf_helper
    body = json.dumps(DENY).encode()
    req = h.Handler.__new__(h.Handler)
    req.path = "/v1/state"
    req.headers = {"Content-Length": str(len(body)), "Authorization": f"Bearer {h.TOKEN}"}
    req.rfile, answers = io.BytesIO(body), []
    req._send = lambda code, answer: answers.append(code)
    before = time.monotonic()
    req.do_PUT()
    assert answers == [200] and h.last_put >= before


def test_the_helper_starts_its_watcher(waf_helper, monkeypatch):
    h = waf_helper
    started = []
    monkeypatch.setattr(h.threading.Thread, "start", lambda self: started.append(self._target))

    class Stop(Exception):
        pass

    def no_server(*a):
        raise Stop

    monkeypatch.setattr(h, "ThreadingHTTPServer", no_server)
    with pytest.raises(Stop):
        h.main()
    assert started == [h.watch_lease]


# ------------------------------------------------------------------ the running controller
def test_the_running_controller_applies_at_once_without_waiting_for_its_cycle(settings):
    from afw.container import build_container

    c = build_container(settings, simulated=True)
    c.policy_service.settings.set_mode(OperatingMode.AUTO, "test")
    c.policy_service.reconcile()
    c.controller.start(None)
    try:
        time.sleep(0.5)  # into the 5 s pause between two cycles
        t = time.monotonic()
        p = c.policy_service.submit(intent())
        assert p.state is S.APPLYING  # left to the reconciler
        while c.policy_service.repo.get(p.policy_id).state is not S.ENFORCED:
            assert time.monotonic() - t < 2
            time.sleep(0.02)
    finally:
        c.controller.stop()


def test_one_silent_device_does_not_hold_back_what_another_one_enforces(settings):
    from test_decision_behavior_only import ra

    from afw.container import build_container
    from afw.domain.risk import EvidenceCategory as E
    from afw.domain.risk import RiskBand

    c = build_container(settings, simulated=True)
    asked = {}
    c.policy_service.ready_for = lambda kind: kind is not K.SOURCE_BLOCK
    c.policy_service.submit = lambda i, degraded: asked.update({i.kind: degraded})
    a = ra([(E.WAF, 40), (E.BEHAVIOR_ML, 15)], [E.WAF, E.BEHAVIOR_ML])
    a = a.model_copy(update={"source_ip": IP})
    c.controller._decide(a, T0, degraded=False)
    assert asked == {K.RATE_LIMIT: False}
    c.controller._decide(a.model_copy(update={"score": 90.0, "band": RiskBand.CRITICAL}), T0, False)
    assert asked[K.SOURCE_BLOCK] is True


def test_retention_purges_old_refusals(settings):
    from afw.container import build_container

    c = build_container(settings)
    seen = []
    c.policy_service.repo.purge_rejected_before = lambda cutoff: seen.append(cutoff) or 0
    c.controller._retention()
    assert len(seen) == 1


def test_the_controller_starts_even_if_the_first_cycle_fails(settings, monkeypatch):
    import afw.cli as cli
    from afw.container import build_container

    c = build_container(settings)
    started = []

    def locked():
        raise OSError("database is locked")

    monkeypatch.setattr(c.policy_service, "reconcile", locked)
    monkeypatch.setattr(c.controller, "start", lambda lines: started.append(1))
    monkeypatch.setattr(cli, "_container", lambda simulated: c)
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    cli.serve(host="127.0.0.1", port=0, simulated=True, receiver=False)
    assert started == [1]


def test_a_large_clock_step_does_not_stop_the_assessment_of_known_sources(lab_cfg):
    from afw.correlation.engine import CorrelationEngine

    e = CorrelationEngine(lab_cfg.risk)
    e._history[IP].enforced.append(T0)
    back = T0 - timedelta(days=30)
    (item,) = e._history_evidence(IP, back)
    assert item.points == 10.0
    e.clock_set_back(back)
    later = back + timedelta(seconds=4 * lab_cfg.risk.history_half_life_s)
    assert e._history_evidence(IP, later) == []  # goes on fading


def test_readiness_does_not_count_rounds_that_failed(settings):
    from afw.api.ops import readiness
    from afw.container import build_container

    c = build_container(settings)
    c.policy_service.background = True
    c.controller.windows.emit = lambda now: (_ for _ in ()).throw(OSError("disk full"))
    with pytest.raises(OSError):
        c.controller.tick(T0)
    c.controller.tick(T0 + timedelta(seconds=1))  # between two rounds: nothing is analysed
    assert not readiness(c)["checks"]["traffic_analysis_running"]["ok"]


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
