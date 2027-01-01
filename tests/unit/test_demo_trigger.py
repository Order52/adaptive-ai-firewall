"""afw.demo.trigger: the SSH-bridge client for the dashboard demo-attack feature
(ADR-046). subprocess.run is mocked throughout -- these tests never touch a real
host or network."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from afw.config import DemoConfig
from afw.demo.trigger import DemoDisabled, DemoRefused, abort, start, status


def _cfg(**kw) -> DemoConfig:
    base = {
        "enabled": True,
        "ssh_key_file": Path("/tmp/key"),
        "ssh_known_hosts_file": Path("/tmp/known_hosts"),
    }
    return DemoConfig(**(base | kw))


def _completed(
    stdout: str = "", returncode: int = 0, stderr: str = ""
) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


def test_disabled_refuses_before_any_ssh_call():
    cfg = _cfg(enabled=False)
    with pytest.raises(DemoDisabled):
        start(cfg, "web-sqli-probe")
    with pytest.raises(DemoDisabled):
        abort(cfg)
    assert status(cfg).state == "disabled"


def test_unlisted_scenario_is_refused_before_any_ssh_call():
    cfg = _cfg()
    with patch("afw.demo.trigger.subprocess.run") as run:
        with pytest.raises(DemoRefused):
            start(cfg, "not-a-real-scenario")
        run.assert_not_called()


def test_start_sends_the_fixed_scenario_command_over_ssh():
    cfg = _cfg()
    with patch("afw.demo.trigger.subprocess.run") as run:
        run.return_value = _completed(json.dumps({"state": "starting", "scenario": "net-portscan"}))
        result = start(cfg, "net-portscan")
    assert result.state == "starting"
    assert result.detail == {"scenario": "net-portscan"}
    argv = run.call_args.args[0]
    assert argv[0] == "ssh"
    assert argv[-1] == "start net-portscan"
    assert str(cfg.ssh_key_file) in argv
    assert any("StrictHostKeyChecking=yes" in a for a in argv)
    assert any("BatchMode=yes" in a for a in argv)


def test_status_and_abort_send_their_own_fixed_word():
    cfg = _cfg()
    with patch("afw.demo.trigger.subprocess.run") as run:
        run.return_value = _completed(json.dumps({"state": "running", "run_id": "r1"}))
        assert status(cfg).state == "running"
        assert run.call_args.args[0][-1] == "status"
        run.return_value = _completed(json.dumps({"state": "aborted", "run_id": "r1"}))
        assert abort(cfg).state == "aborted"
        assert run.call_args.args[0][-1] == "abort"


def test_nonzero_exit_is_reported_as_error_not_raised():
    cfg = _cfg()
    with patch("afw.demo.trigger.subprocess.run") as run:
        run.return_value = _completed(stderr="permission denied", returncode=255)
        result = status(cfg)
    assert result.state == "error"
    assert "permission denied" in result.detail["error"]


def test_unreadable_response_is_reported_as_error():
    cfg = _cfg()
    with patch("afw.demo.trigger.subprocess.run") as run:
        run.return_value = _completed(stdout="not json")
        result = status(cfg)
    assert result.state == "error"
    assert "unreadable host response" in result.detail["error"]


def test_response_missing_state_is_reported_as_error():
    cfg = _cfg()
    with patch("afw.demo.trigger.subprocess.run") as run:
        run.return_value = _completed(stdout=json.dumps({"scenario": "x"}))
        result = status(cfg)
    assert result.state == "error"
    assert "malformed host response" in result.detail["error"]


def test_ssh_timeout_is_reported_as_error():
    cfg = _cfg()
    with patch("afw.demo.trigger.subprocess.run") as run:
        run.side_effect = subprocess.TimeoutExpired(cmd=["ssh"], timeout=15)
        result = status(cfg)
    assert result.state == "error"
    assert "timed out" in result.detail["error"]
