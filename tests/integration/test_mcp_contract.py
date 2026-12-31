"""The MCP tools against the real API: right routes and shapes, and the refusals a person gets."""

from __future__ import annotations

from ipaddress import IPv4Address

import pytest
from test_api_security import _build

from afw.mcp import server as mcp

USER = IPv4Address("10.77.20.60")


@pytest.fixture
def connect(settings, tmp_path, monkeypatch):
    client, tokens, c, _ = _build(settings, tmp_path)

    class AsRole:  # what mcp._client() returns: used as a context manager, one per call
        def __init__(self, role):
            self.role = role

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def get(self, path, params=None):
            return client.get(path, params=params, headers=tokens[self.role])

        def post(self, path, json=None):
            return client.post(path, json=json, headers=tokens[self.role])

    def use(role="operator"):
        monkeypatch.setattr(mcp, "_client", lambda: AsRole(role))
        return c

    return use


def test_every_read_tool_answers(connect):
    connect()
    for tool in (
        mcp.lab_health,
        mcp.overview,
        mcp.adaptation_status,
        mcp.shadow_learning,
        mcp.challenger_lifecycle,
    ):
        assert isinstance(tool(), dict), tool.__name__
    for tool in (
        mcp.recent_detections,
        mcp.risk_assessments,
        mcp.model_status,
        mcp.application_profiles,
        mcp.active_policies,
        mcp.policy_history,
        mcp.experiment_results,
    ):
        assert isinstance(tool(), list), tool.__name__


def test_block_explain_and_unblock_round_trip(connect):
    connect()
    assert mcp.simulate_restriction(USER, "waf_deny")["valid"] is True
    assert mcp.simulate_block(USER)["valid"] is True
    p = mcp.block_source(USER, 120, "suspicious")
    assert p["state"] in {"validated", "applying", "applied_unverified", "enforced"}, p
    assert mcp.explain_policy(p["policy_id"])["policy_id"] == p["policy_id"]
    assert p["policy_id"] in {x["policy_id"] for x in mcp.policy_history()}
    assert mcp.unblock(p["policy_id"])["state"] in {"rolled_back", "revoked", "expired"}


def test_an_agent_cannot_block_infrastructure(connect):
    connect()
    for ip in ("10.77.50.10", "10.77.30.10", "10.77.20.1"):
        r = mcp.restrict_source(IPv4Address(ip), "firewall_block")
        assert r.get("error") or r["state"] == "rejected", (ip, r)
        assert mcp.simulate_block(IPv4Address(ip))["valid"] is False


def test_an_operator_agent_cannot_change_the_mode(connect):
    c = connect("operator")
    before = c.settings_repo.get_mode()
    assert mcp.set_mode("auto")["error"] == 403
    assert c.settings_repo.get_mode() is before


def test_a_viewer_agent_can_look_but_not_touch(connect):
    connect("viewer")
    assert mcp.lab_health()["mode"]
    assert mcp.block_source(USER)["error"] == 403
    assert mcp.country_policy("CN", "outbound")["error"] == 403
    assert mcp.feedback("false_positive", USER)["error"] == 403


def test_simulated_country_policy_and_feedback(connect):
    connect()
    p = mcp.country_policy("cn", "outbound", 600)
    assert p["intent"]["target"]["country_code"] == "CN" and p["intent"]["target"]["simulated"]
    assert "error" not in mcp.feedback("false_positive", USER, note="my own test")
    assert mcp.approve_policy("pol-missing")["error"] == 409
    assert mcp.reject_policy("pol-missing", "no")["error"] == 409
