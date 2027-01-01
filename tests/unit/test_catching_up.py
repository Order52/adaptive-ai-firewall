"""A sensor that is behind, or repeats its log, must neither push out nor distort what happens now,
and nobody but a sensor may make the controller think so (ADR-057, point 7)."""

from __future__ import annotations

import datetime as dt
import queue
import threading
import time
from ipaddress import IPv4Address

import pytest
from test_provenance import APP, OBS_T, WAF
from test_telemetry import access_line, app_line, audit_line
from test_telemetry_v2 import ids_line

from afw.container import build_container
from afw.domain.features import WindowSpec
from afw.features.extract import EndpointCatalog
from afw.features.windows import SlidingWindows
from afw.telemetry.parsers.lines import classify, parse_waf_access

CATALOG = EndpointCatalog(frozenset({"/login"}), frozenset(), frozenset({"/login"}))


@pytest.fixture
def ctl(settings):
    """The controller at the moment the sample lines were written."""
    c = build_container(settings, simulated=True).controller
    c.clock = lambda: OBS_T
    return c


def old(line: str) -> str:
    assert "1790000000." in line
    return line.replace("1790000000.", "1789990000.")


def counts(ctl) -> dict[str, int]:
    return ctl.stats.snapshot()["counts"]


def test_only_a_sensor_can_say_that_it_is_behind_and_it_ends_by_itself(ctl, monkeypatch):
    ctl.ingest_line(APP, old(app_line()))  # plaintext: anyone could send it, so it proves nothing
    ctl.ingest_line(APP, app_line(rid="d" * 32), "app")  # current
    assert not ctl.degraded()
    ctl.ingest_line(APP, old(app_line(rid="e" * 32)), "app")
    assert ctl.degraded() and counts(ctl)["late:app"] == 1
    monkeypatch.setattr("afw.services.runtime.CATCHING_UP_S", 0.0)
    assert not ctl.degraded()


def test_a_client_that_sends_slowly_does_not_suspend_protection(ctl):
    """The WAF stamps its audit record when the request begins, minutes before it is written."""
    ctl.ingest_line(WAF, access_line(), "waf")
    ctl.clock = lambda: dt.datetime(2030, 1, 1, tzinfo=dt.UTC)
    ctl.ingest_line(WAF, audit_line(), "waf")
    assert not ctl.degraded() and "late:waf" not in counts(ctl)
    (o,) = ctl.correlator.flush(force=True)
    assert o.waf_rule_ids  # and the evidence still reaches its request


def test_an_old_firewall_alert_shows_that_fw01_is_behind(ctl):
    ctl.clock = lambda: dt.datetime(2026, 10, 27, 12, 0, 5, tzinfo=dt.UTC)
    ctl.ingest_line(WAF, ids_line(), "ids")
    assert not ctl.degraded()
    ctl.clock = lambda: dt.datetime(2026, 10, 27, 13, 0, 5, tzinfo=dt.UTC)
    ctl.ingest_line(WAF, ids_line(), "ids")
    assert ctl.degraded()


def test_a_replayed_log_does_not_push_out_a_live_request(ctl):
    ctl.correlator.max_pending = 3
    ctl.ingest_line(WAF, access_line(), "waf")
    for i in range(50):
        ctl.ingest_line(APP, old(app_line(rid=f"{i:032x}")), "app")
    ctl.ingest_line(APP, app_line(), "app")
    (o,) = ctl.correlator.flush(force=True)
    assert o.app_joined and "join_overflow" not in counts(ctl)


def test_a_log_sent_twice_changes_nothing(ctl):
    """After a power cut one sensor repeats the end of its log; the other one does not."""
    ctl.correlator.max_pending = 5
    lines = [old(access_line(rid=f"{i:032x}")) for i in range(40)]
    for again in (False, True):
        for line in lines:
            ctl.ingest_line(WAF, line, "waf")
        ctl.correlator._emitted.clear()  # the controller was restarted in between as well
        stored = ctl.events.add_observations(ctl.correlator.flush(force=True))
        assert len(stored) == (0 if again else 40)
    assert "join_overflow" not in counts(ctl)


ATTACKER = IPv4Address("10.77.10.10")


@pytest.mark.parametrize("behind", ["waf", "app"])
def test_failed_logins_count_while_one_sensor_is_behind(ctl, behind):
    """Its lines of current requests arrive behind the old ones, here 20 s after the other half."""
    first, second = (APP, app_line, "app"), (WAF, access_line, "waf")
    if behind == "app":
        first, second = second, first
    began = time.monotonic()
    for sender, line, role in (first, second):
        for i in range(20):
            ctl.ingest_line(sender, line(rid=f"{i:032x}"), role)
        for table in (ctl.correlator._pending, ctl.correlator._late):
            for slot in table.values():
                slot.first_seen = began - 20
        ctl.tick()
    assert ctl.auth.streaks(ATTACKER, OBS_T) == {"abcd": 20}
    assert "orphan_app" not in counts(ctl)


def test_a_login_repeated_with_its_log_does_not_count_twice(ctl):
    """Or a user who mistyped three times would look like someone guessing."""
    for again in range(3):
        for i in range(3):
            ctl.ingest_line(WAF, access_line(rid=f"{i:032x}"), "waf")
        for slot in ctl.correlator._pending.values():
            slot.first_seen -= 20
        ctl.tick()  # stored without the application's half
        for i in range(3):
            ctl.ingest_line(APP, app_line(rid=f"{i:032x}"), "app")
        ctl.tick()
        ctl.correlator._emitted.clear()  # the controller no longer remembers the ids
        assert ctl.auth.streaks(ATTACKER, OBS_T) == {"abcd": 3}, again


def observation(ctl, line: str):
    ctl.correlator.add_access(parse_waf_access(classify(line)[1]))
    (o,) = ctl.correlator.flush(force=True)
    return o


def test_old_requests_arriving_after_newer_ones_are_not_counted_as_happening_now(ctl):
    windows = SlidingWindows(WindowSpec(length_s=30, min_requests=1), CATALOG, 10)
    windows.add(observation(ctl, access_line(rid="a" * 32)))
    for i in range(40):
        windows.add(observation(ctl, old(access_line(rid=f"{i:032x}"))))
    windows.add(observation(ctl, access_line(rid="b" * 32)))
    (v,) = windows.emit(OBS_T)
    assert v.n_requests == 2


def test_requests_leave_the_joining_table_in_time_order(ctl):
    ctl.ingest_line(WAF, access_line(rid="a" * 32), "waf")
    ctl.ingest_line(WAF, old(access_line(rid="b" * 32)), "waf")
    out = ctl.correlator.flush(force=True)
    assert [o.request_id[0] for o in out] == ["b", "a"]


def test_a_backlog_is_taken_much_faster_than_one_queue_per_second(ctl):
    """Measured on the lab: a sensor that repeats its log sends in bursts, with gaps of 0.1 to 0.2 s
    after it had to wait. Those gaps must not end in the processor's pause of a second."""
    size, rounds = ctl.cfg.telemetry.queue_size, 8
    ctl.lines = queue.Queue(maxsize=size)

    def sensor() -> None:
        for i in range(size * rounds):
            if i % 1000 == 0:
                time.sleep(0.15)
            while True:
                try:
                    ctl.lines.put_nowait((APP, old(app_line(rid=f"{i:032x}")), "app"))
                    break
                except queue.Full:
                    time.sleep(0.05)

    began = time.monotonic()
    threading.Thread(target=sensor, daemon=True).start()
    ctl._spawn("processor", ctl._process_loop, 1.0, ctl._next_round)
    try:
        while counts(ctl).get("late:app", 0) < size * rounds:
            assert time.monotonic() - began < rounds * 0.7, "no faster than one queue per second"
            time.sleep(0.02)
        assert ctl.last_tick_mono is not None  # and it still assessed in between
    finally:
        ctl._stop.set()
        ctl._next_round.set()


def test_the_processor_pauses_again_when_the_backlog_is_gone(ctl):
    ctl.lines = queue.Queue()
    for i in range(ctl.cfg.telemetry.queue_size):
        ctl.lines.put((APP, old(app_line(rid=f"{i:032x}")), "app"))
    ctl._process_loop()
    assert ctl._next_round.is_set()
    ctl._next_round.clear()  # as the processor thread does
    ctl._process_loop()
    assert not ctl._next_round.is_set()


def test_during_a_backlog_a_round_begins_by_waiting_for_the_sensor(ctl):
    ctl.lines = queue.Queue()
    ctl._backlog = True
    threading.Timer(0.1, ctl.lines.put, [(APP, old(app_line()), "app")]).start()
    ctl._process_loop()
    assert counts(ctl)["late:app"] == 1


def test_a_round_ends_even_if_lines_never_stop(ctl, monkeypatch):
    class Endless:
        def get(self, block=True, timeout=None):
            return APP, app_line(), None

    monkeypatch.setattr("afw.services.runtime.DRAIN_S", 0.05)
    ctl.lines = Endless()
    ctl._process_loop()
    assert ctl.last_tick_mono is not None
