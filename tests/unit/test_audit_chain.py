"""ADR-053: the audit log shows when a row was edited, removed or inserted."""

from __future__ import annotations

import threading

import pytest
from sqlalchemy import text

from afw.persistence.db import make_engine, upgrade
from afw.persistence.repositories import SqlAuditLog


@pytest.fixture
def log(tmp_path):
    url = f"sqlite:///{tmp_path}/a.sqlite3"
    upgrade(url)
    return SqlAuditLog(make_engine(url))


def fill(log: SqlAuditLog, n: int = 5) -> None:
    for i in range(n):
        log.record("admin", "mode.set", f"s{i}", {"n": i, "é": "ü"})


def run(log: SqlAuditLog, sql: str) -> None:
    with log.engine.begin() as c:
        c.execute(text(sql))


def test_an_untouched_log_verifies(log):
    assert log.verify()["ok"] is True  # empty
    fill(log)
    v = log.verify()
    assert (v["ok"], v["chained"], v["unchained"], v["broken_at"]) == (True, 5, 0, None)
    assert len(str(v["head"])) == 64


@pytest.mark.parametrize(
    ("sql", "broken_at"),
    [
        ("UPDATE audit SET detail='{}' WHERE id=3", 3),
        ("UPDATE audit SET actor='someone' WHERE id=1", 1),
        ("UPDATE audit SET at='2020-01-01 00:00:00.000000' WHERE id=2", 2),
        ("DELETE FROM audit WHERE id=3", 4),
        ("DELETE FROM audit WHERE id=1", 2),
        ("UPDATE audit SET hash=NULL WHERE id=4", 4),
        (
            "INSERT INTO audit(id,at,actor,action,subject,detail) "
            "VALUES (6,'2026-01-01 00:00:00.000000','x','y','z','{}')",
            6,
        ),
    ],
)
def test_tampering_is_located(log, sql, broken_at):
    fill(log)
    run(log, sql)
    v = log.verify()
    assert v["ok"] is False and v["broken_at"] == broken_at


def test_cutting_off_the_newest_rows_changes_the_head(log):
    """The chain alone cannot see this; comparing ``head`` with a stored copy can."""
    fill(log)
    before = log.verify()["head"]
    run(log, "DELETE FROM audit WHERE id=5")
    after = log.verify()
    assert after["ok"] is True and after["head"] != before


def test_rows_older_than_the_chain_are_reported_not_vouched_for(tmp_path):
    url = f"sqlite:///{tmp_path}/old.sqlite3"
    upgrade(url, "0004")
    log = SqlAuditLog(make_engine(url))
    row = "INSERT INTO audit(at,actor,action,subject,detail) VALUES "
    run(log, row + "('2026-01-01 00:00:00.000000','a','b','c','{}')")
    upgrade(url)
    fill(log, 2)
    v = log.verify()
    assert (v["ok"], v["unchained"], v["chained"]) == (True, 1, 2)


def test_concurrent_writers_keep_one_chain(log):
    ts = [threading.Thread(target=fill, args=(log, 10)) for _ in range(6)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    v = log.verify()
    assert v["ok"] is True and v["chained"] == 60
