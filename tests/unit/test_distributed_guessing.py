"""ADR-052: one account guessed from many addresses, each below the per-source threshold."""

from __future__ import annotations

import datetime as dt
from ipaddress import IPv4Address

from conftest import T0
from test_auth_controls import login

from afw.correlation.auth import AuthTracker

ATTACKERS = [IPv4Address(f"10.77.10.{n}") for n in range(200, 208)]
OWNER = IPv4Address("10.77.20.50")


def attempt(t: AuthTracker, src: IPv4Address, at: float, user: str | None = "admin", ok=False):
    t.add(login(at, user, ok=ok).model_copy(update={"client_ip": src}))


def codes(t: AuthTracker, src: IPv4Address, at: float) -> list[str]:
    return [e.code for e in t.evidence(src, T0 + dt.timedelta(seconds=at))]


def attack(sources=ATTACKERS, each=4, user: str | None = "admin") -> AuthTracker:
    t = AuthTracker({"/login"})
    for i in range(each):
        for j, src in enumerate(sources):
            attempt(t, src, i * 8 + j * 0.5, user)
    return t


def test_every_address_of_a_distributed_attack_is_named():
    t = attack()
    for src in ATTACKERS:
        assert codes(t, src, 30) == ["distributed_guessing"]
    (ev,) = t.evidence(ATTACKERS[0], T0 + dt.timedelta(seconds=30))
    assert ev.points == 23.0  # 20 + (8 - 5) sources
    assert "8 addresses (32 failed logins), 4 of them from this one" in ev.detail


def test_four_addresses_or_a_single_guess_each_is_not_enough():
    assert codes(attack(ATTACKERS[:4]), ATTACKERS[0], 30) == []
    many = [IPv4Address(f"10.77.10.{n}") for n in range(100, 120)]
    assert codes(attack(many, each=1), many[0], 12) == []  # documented limit


def test_the_owner_mistyping_once_during_the_attack_is_left_alone():
    t = attack()
    attempt(t, OWNER, 25)
    assert codes(t, OWNER, 30) == []


def test_the_owner_logging_in_does_not_hide_the_attack():
    t = attack()
    attempt(t, OWNER, 26, ok=True)
    assert codes(t, OWNER, 30) == []
    assert codes(t, ATTACKERS[0], 30) == ["distributed_guessing"]


def test_a_source_that_gets_in_is_no_longer_counted():
    t = attack(ATTACKERS[:5], each=2)
    assert codes(t, ATTACKERS[0], 12) == ["distributed_guessing"]
    attempt(t, ATTACKERS[4], 11, ok=True)
    assert codes(t, ATTACKERS[0], 12) == []


def test_unrelated_users_are_never_pooled():
    t = AuthTracker({"/login"})
    for j, src in enumerate(ATTACKERS):  # everyone mistypes their own password twice
        attempt(t, src, j, f"user{j}")
        attempt(t, src, j + 0.5, f"user{j}")
    assert codes(t, ATTACKERS[0], 10) == []
    # nor are attempts whose account is unknown
    assert codes(attack(user=None), ATTACKERS[0], 30) == []


def test_old_failures_expire_and_the_index_is_freed():
    t = attack()
    attempt(t, ATTACKERS[0], 1000)
    attempt(t, ATTACKERS[0], 1001)
    assert codes(t, ATTACKERS[0], 1002) == []
    t.prune(T0 + dt.timedelta(seconds=2000))
    assert t._failing == {} and t._src == {}
