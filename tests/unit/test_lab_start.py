"""`afw lab start` must survive one slow or broken node (a host reboot leaves VMs stopped)."""

import httpx
import pytest
from typer.testing import CliRunner

from afw.cli import app
from afw.lab.gns3 import Gns3Client, Gns3Error


class FakeGns3:
    def __init__(self, broken: str = "", slow: str = "") -> None:
        self.broken, self.slow, self.calls = broken, slow, []

    def find_project(self, _name):
        return {"project_id": "p"}

    def node_by_name(self, _pid):
        return {n: {"node_id": n, "status": "stopped"} for n in ("APP01", "DB01", "FW01")}

    def node_action(self, _pid, nid, _action):
        self.calls.append(nid)
        if nid == self.broken:
            raise Gns3Error("boom")
        if nid == self.slow:
            raise httpx.ReadTimeout("slow")

    def wait_status(self, _pid, _nid, _status, timeout=60):
        return None


def run(monkeypatch: pytest.MonkeyPatch, fake: FakeGns3, *args: str):
    monkeypatch.setattr(Gns3Client, "from_env", classmethod(lambda _cls: fake))
    return CliRunner().invoke(app, ["lab", "start", *args])


def test_firewall_starts_first_and_a_slow_node_still_counts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeGns3(slow="APP01")
    result = run(monkeypatch, fake)
    assert result.exit_code == 0, result.output
    assert fake.calls[0] == "FW01"
    assert "started APP01" in result.output


def test_one_broken_node_does_not_abort_the_rest(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeGns3(broken="APP01")
    result = run(monkeypatch, fake)
    assert result.exit_code == 1
    assert sorted(fake.calls) == ["APP01", "DB01", "FW01"]
    assert "not started: APP01" in result.output


def test_unknown_node_name_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    assert run(monkeypatch, FakeGns3(), "NOPE").exit_code == 1
