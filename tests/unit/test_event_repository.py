"""SqlEventRepository.add_observations: batched insert must behave exactly like the
original one-row-at-a-time path, including idempotent replay of duplicate request ids
-- a perf change (one INSERT per batch instead of one per row), not a behaviour change."""

from __future__ import annotations

from datetime import datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path

from afw.domain.events import HttpObservation
from afw.persistence.db import make_engine, upgrade
from afw.persistence.repositories import SqlEventRepository

T0 = datetime(2026, 1, 1, 0, 0, 0)


def _obs(i: int, **overrides: object) -> HttpObservation:
    defaults: dict[str, object] = dict(
        event_id=f"evt-{i}",
        request_id=f"req-{i}",
        app_id="rental",
        observed_at=T0 + timedelta(seconds=i),
        client_ip=IPv4Address("10.77.30.10"),
        method="GET",
        path="/",
        route="/",
        status=200,
    )
    return HttpObservation(**{**defaults, **overrides})


def _repo(tmp_path: Path) -> SqlEventRepository:
    url = f"sqlite:///{tmp_path / 'afw.sqlite3'}"
    upgrade(url)
    return SqlEventRepository(make_engine(url))


def test_all_new_observations_are_all_accepted(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    items = [_obs(i) for i in range(20)]
    added = repo.add_observations(items)
    assert [o.request_id for o in added] == [o.request_id for o in items]


def test_replaying_the_same_batch_adds_nothing_the_second_time(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    items = [_obs(i) for i in range(10)]
    first = repo.add_observations(items)
    second = repo.add_observations(items)
    assert len(first) == 10
    assert second == []


def test_a_batch_mixing_new_and_already_stored_ids_accepts_only_the_new_ones(
    tmp_path: Path,
) -> None:
    repo = _repo(tmp_path)
    repo.add_observations([_obs(i) for i in range(5)])
    mixed = [_obs(i) for i in range(3, 8)]  # 3,4 already stored; 5,6,7 new
    added = repo.add_observations(mixed)
    assert sorted(o.request_id for o in added) == ["req-5", "req-6", "req-7"]


def test_duplicate_request_id_within_one_batch_keeps_only_the_first(tmp_path: Path) -> None:
    """Two observations sharing a request id arrive in the same call (e.g. a retried
    sub-batch concatenated with the original): the batched INSERT raises, the fallback
    per-row path must then behave exactly as the pre-optimisation code did."""
    repo = _repo(tmp_path)
    dup = _obs(0, event_id="evt-0b")
    added = repo.add_observations([_obs(0), dup])
    assert [o.request_id for o in added] == ["req-0"]
    assert [o.event_id for o in added] == ["evt-0"]


def test_empty_batch_is_a_no_op(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    assert repo.add_observations([]) == []
