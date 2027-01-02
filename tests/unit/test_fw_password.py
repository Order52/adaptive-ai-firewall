"""Resetting FW01's root password: only that field changes, and it is never lost or printed."""

from __future__ import annotations

import json
import stat

import httpx
import pytest
from typer.testing import CliRunner

from afw.cli import app
from afw.lab import fw_password as fp
from afw.lab import provision_ids

NEW = "Correct-Horse-9"


def _client(answer, users=None, seen=None):
    users = (
        [{"uuid": "u-1", "name": "root"}, {"uuid": "u-2", "name": "x"}] if users is None else users
    )

    def handle(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/auth/user/search"):
            return httpx.Response(200, json={"rows": users})
        if seen is not None:
            seen.append((req.url.path, json.loads(req.content)))
        return answer(req)

    return httpx.Client(base_url="https://fw/api", transport=httpx.MockTransport(handle))


def _store(tmp_path):
    p = tmp_path / "root.password"
    p.write_text("old")
    return p


def test_only_the_password_of_root_is_sent_and_then_stored(tmp_path):
    store, seen, said = _store(tmp_path), [], []
    c = _client(lambda r: httpx.Response(200, json={"result": "saved"}), seen=seen)
    fp.reset_root(c, NEW, store=store, log=said.append)
    assert seen == [("/api/auth/user/set/u-1", {"user": {"name": "root", "password": NEW}})]
    assert store.read_text() == NEW and stat.S_IMODE(store.stat().st_mode) == 0o600
    assert [p.name for p in tmp_path.iterdir()] == ["root.password"]
    assert NEW not in "".join(said)


@pytest.mark.parametrize(
    "reply",
    [
        httpx.Response(200, json={"result": "failed", "validations": {"user.password": "weak"}}),
        httpx.Response(403, json={"status": 403}),
    ],
)
def test_a_refusal_keeps_the_stored_password(tmp_path, reply):
    store = _store(tmp_path)
    with pytest.raises(RuntimeError, match="refused the change") as e:
        fp.reset_root(_client(lambda r: reply), NEW, store=store)
    assert store.read_text() == "old" and NEW not in str(e.value)
    assert [p.name for p in tmp_path.iterdir()] == ["root.password"]


def test_a_lost_answer_does_not_lose_the_new_password(tmp_path):
    def lost(req):
        raise httpx.ReadTimeout("slow", request=req)

    store = _store(tmp_path)
    with pytest.raises(RuntimeError, match="may be in force") as e:
        fp.reset_root(_client(lost), NEW, store=store)
    pending = tmp_path / "root.password.new"
    assert store.read_text() == "old" and pending.read_text() == NEW
    assert stat.S_IMODE(pending.stat().st_mode) == 0o600 and NEW not in str(e.value)


@pytest.mark.parametrize(
    "users", [[], [{"uuid": "a", "name": "root"}, {"uuid": "b", "name": "root"}]]
)
def test_it_stops_unless_there_is_exactly_one_root(tmp_path, users):
    seen: list = []
    with pytest.raises(RuntimeError, match="expected one root"):
        fp.reset_root(_client(None, users, seen), NEW, store=_store(tmp_path))
    assert not seen


@pytest.mark.parametrize("bad", ["short", "has a space in it", "pässwörd-long-enough", ""])
def test_unusable_passwords_never_reach_the_firewall(tmp_path, bad):
    seen: list = []
    with pytest.raises(ValueError):
        fp.reset_root(_client(None, seen=seen), bad, store=_store(tmp_path))
    assert not seen


def test_the_command_asks_first_and_makes_a_strong_password_on_enter(monkeypatch):
    used: list[str] = []
    monkeypatch.setattr(provision_ids, "client", lambda: _client(None))
    monkeypatch.setattr(fp, "reset_root", lambda c, password, **_: used.append(password))
    run = CliRunner().invoke
    assert run(app, ["lab", "reset-fw-password"], input="n\n").exit_code == 1 and not used
    assert run(app, ["lab", "reset-fw-password"], input=f"y\n{NEW}\nother\n").exit_code == 1
    assert run(app, ["lab", "reset-fw-password"], input="y\nshort\n").exit_code == 1 and not used
    made = run(app, ["lab", "reset-fw-password"], input="y\n\n")
    assert made.exit_code == 0 and fp.problem(used[0]) is None and used[0] not in made.output
    typed = run(app, ["lab", "reset-fw-password"], input=f"y\n{NEW}\n{NEW}\n")
    assert typed.exit_code == 0 and used[1] == NEW and NEW not in typed.output


def test_a_short_password_needs_the_owner_to_say_so(tmp_path):
    store, seen = _store(tmp_path), []
    c = _client(lambda r: httpx.Response(200, json={"result": "saved"}), seen=seen)
    with pytest.raises(ValueError, match="--allow-short"):
        fp.reset_root(c, "abc", store=store)
    assert not seen
    fp.reset_root(c, "abc", allow_short=True, store=store)
    assert store.read_text() == "abc" and len(seen) == 1
    assert fp.problem("", allow_short=True) and fp.problem("a b", allow_short=True)
