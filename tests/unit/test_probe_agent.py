"""The probe agent's own allow-list (traffic/probe_agent.py): it must stay a fixed-argv tool.

The agent runs on lab hosts and accepts only a command from a fixed set and a target NAME from
its own list; these tests pin the exact argv, the refusals and the output cap.
"""

from __future__ import annotations

import importlib.util
import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest

AGENT = Path(__file__).resolve().parents[2] / "traffic" / "probe_agent.py"
SRC = "10.77.20.10"


@pytest.fixture
def agent(tmp_path, monkeypatch):
    tok = tmp_path / "probe.token"
    tok.write_text("s3cret\n")
    monkeypatch.setenv("AFW_PROBE_TOKEN_FILE", str(tok))
    monkeypatch.setenv("AFW_PROBE_CALLER", "127.0.0.1")
    monkeypatch.setenv("AFW_PROBE_EGRESS", "cf=1.1.1.1:443")
    monkeypatch.setenv(
        "AFW_PROBE_DIAG",
        "waf=10.77.30.10:443,app=10.77.40.10:8000,db=10.77.60.10:5432,cf=1.1.1.1:443",
    )
    spec = importlib.util.spec_from_file_location("probe_agent_under_test", AGENT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "local_addresses", lambda: {SRC, "127.0.0.1"})
    return mod


def test_diag_builds_exact_fixed_argv(agent, monkeypatch):
    calls: list[list[str]] = []
    monkeypatch.setattr(agent, "_run", lambda argv, timeout: (calls.append(argv), (0, "ok"))[1])
    agent.diag(SRC, "ping", "cf")
    agent.diag(SRC, "tcp", "waf")
    agent.diag(SRC, "curl_head", "waf")
    agent.diag(SRC, "curl_head", "app")
    assert calls == [
        ["/usr/bin/ping", "-n", "-c", "3", "-W", "2", "-I", SRC, "1.1.1.1"],
        ["/usr/bin/nc", "-z", "-v", "-w", "4", "-s", SRC, "10.77.30.10", "443"],
        [
            "/usr/bin/curl",
            "-sk",
            "-I",
            "--max-time",
            "6",
            "--interface",
            SRC,
            "-o",
            "-",
            "https://10.77.30.10:443/",
        ],
        [
            "/usr/bin/curl",
            "-sk",
            "-I",
            "--max-time",
            "6",
            "--interface",
            SRC,
            "-o",
            "-",
            "http://10.77.40.10:8000/",
        ],
    ]


def test_curl_is_only_for_web_ports_and_runs_nothing_otherwise(agent, monkeypatch):
    monkeypatch.setattr(agent, "_run", lambda *a: pytest.fail("must not run"))
    assert agent.diag(SRC, "curl_head", "db") == {
        "source": SRC,
        "error": "curl_not_for_this_target",
    }


def test_traceroute_is_icmp_ttl_probes_and_stops_at_the_destination(agent, monkeypatch):
    calls: list[list[str]] = []

    def fake(argv, timeout):
        calls.append(argv)
        ttl = int(argv[argv.index("-t") + 1])
        if ttl < 3:
            return 1, f"From 10.77.20.{ttl} icmp_seq=1 Time to live exceeded\n"
        return 0, "64 bytes from 1.1.1.1: icmp_seq=1 ttl=55 time=4 ms\n"

    monkeypatch.setattr(agent, "_run", fake)
    r = agent.diag(SRC, "traceroute", "cf")
    assert [a[a.index("-t") + 1] for a in calls] == ["1", "2", "3"]
    assert all(a[:3] == ["/usr/bin/ping", "-n", "-c"] and a[-1] == "1.1.1.1" for a in calls)
    assert r["exit"] == 0 and r["output"].splitlines()[-1].strip().endswith("1.1.1.1")


def test_output_is_capped(agent, monkeypatch):
    monkeypatch.setattr(agent, "_run", lambda *a: (0, "x" * 50000))
    assert len(agent.diag(SRC, "ping", "cf")["output"]) == agent.DIAG_MAX


def test_target_names_cannot_start_with_a_dash_or_be_an_address(agent):
    for bad in ("-oProxyCommand=x=1.1.1.1:443", "Cf=1.1.1.1:443", "a b=1.1.1.1:443"):
        with pytest.raises(ValueError):
            agent._egress_targets(bad)
    with pytest.raises(ValueError):
        agent._egress_targets("ok=--version:443")  # the host must be an IPv4 literal


def _serve(agent):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), agent.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _get(srv, params, token="s3cret", op="diag"):
    h = {"Authorization": f"Bearer {token}"} if token else {}
    return httpx.get(f"http://127.0.0.1:{srv.server_port}/v1/{op}", params=params, headers=h)


def test_handler_refuses_unknown_commands_targets_tokens_and_callers(agent, monkeypatch):
    monkeypatch.setattr(agent, "_run", lambda *a: (0, "ran"))
    srv = _serve(agent)
    try:
        ok = {"source": SRC, "command": "ping", "target": "cf"}
        assert _get(srv, ok).status_code == 200
        assert _get(srv, {**ok, "command": "bash"}).status_code == 400
        assert _get(srv, {**ok, "command": "ping -c1 8.8.8.8"}).status_code == 400
        assert _get(srv, {**ok, "target": "nope"}).status_code == 400
        assert _get(srv, {**ok, "target": "1.1.1.1"}).status_code == 400
        assert _get(srv, {**ok, "target": "-x"}).status_code == 400
        assert _get(srv, {**ok, "source": "bad"}).status_code == 400
        assert _get(srv, ok, token="wrong").status_code == 401
        assert _get(srv, ok, token=None).status_code == 401
        assert _get(srv, {**ok, "source": "10.9.9.9"}).json()["error"] == "source_not_local"
        assert _get(srv, ok, op="shell").status_code == 404
        # a caller that is not the controller is refused before anything else
        agent.ALLOWED_CALLERS.clear()
        assert _get(srv, ok).status_code == 403
        body = json.dumps(_get(srv, ok).json())
        assert "ran" not in body
    finally:
        srv.shutdown()
