from __future__ import annotations

from datetime import UTC, datetime

import yaml
from fastapi.testclient import TestClient

from afw.api.app import create_app
from afw.api.auth import TokenStore
from afw.container import build_container


def client_with_tokens(settings):
    # a private token file per test: under pytest-xdist a shared path is a write race
    settings = settings.model_copy(update={"api_tokens_file": settings.data_dir / "tokens.yaml"})
    tokens, entries = {}, []
    for name, role, channel in [
        ("viewer", "viewer", "api"),
        ("op", "operator", "api"),
        ("admin", "admin", "api"),
        ("claude", "operator", "mcp"),
        ("fw", "firewall", "api"),
    ]:
        tok, entry = TokenStore.issue(name, role, channel)
        tokens[name] = {"Authorization": f"Bearer {tok}"}
        entries.append(entry)
    settings.api_tokens_file.parent.mkdir(parents=True, exist_ok=True)
    settings.api_tokens_file.write_text(yaml.safe_dump(entries))
    c = build_container(settings, simulated=True)
    c.policy_service.reconcile()
    return TestClient(create_app(c)), tokens, c


def test_auth_roles_and_validated_mutations(settings, tmp_path):
    settings = settings.model_copy(update={"api_tokens_file": tmp_path / "tokens.yaml"})
    client, tok, _ = client_with_tokens(settings)
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/overview").status_code == 401
    assert client.get("/api/overview", headers=tok["viewer"]).status_code == 200

    body = {
        "kind": "source_block",
        "target": {"type": "source", "source_ip": "10.77.10.40"},
        "duration_s": 120,
        "reason": "test",
    }
    assert client.post("/api/policies", json=body, headers=tok["viewer"]).status_code == 403
    r = client.post("/api/policies", json=body, headers=tok["claude"])
    assert r.status_code == 200 and r.json()["state"] == "enforced"
    assert r.json()["intent"]["origin"] == "mcp"

    bad = {**body, "target": {"type": "source", "source_ip": "10.77.50.10"}}
    r = client.post("/api/policies", json=bad, headers=tok["op"])
    assert r.json()["state"] == "rejected"
    sim = client.post("/api/policies/simulate", json=bad, headers=tok["op"]).json()
    assert not sim["valid"] and any("protected" in e for e in sim["errors"])

    # free-form text is not a valid policy shape
    raw = {"kind": "source_block", "target": {"type": "raw", "rule": "pass all"}, "duration_s": 60}
    assert client.post("/api/policies", json=raw, headers=tok["admin"]).status_code == 422

    assert client.post("/api/mode", json={"mode": "auto"}, headers=tok["op"]).status_code == 403
    assert client.post("/api/mode", json={"mode": "auto"}, headers=tok["admin"]).status_code == 200

    pid = client.get("/api/policies", headers=tok["viewer"]).json()[-1]["policy_id"]
    ex = client.get(f"/api/policies/{pid}/explain", headers=tok["viewer"]).json()
    assert ex["enforcement"]["state"] in ("enforced", "rejected")
    assert client.get("/", headers={}).status_code == 200  # dashboard shell


def test_shadow_learning_endpoint_is_read_only_and_reports_state(settings):
    client, tok, _ = client_with_tokens(settings)
    assert client.get("/api/learning/shadow").status_code == 401
    body = client.get("/api/learning/shadow", headers=tok["viewer"]).json()
    status = body["status"]
    assert status["mode"].startswith("shadow")
    assert status["challenger"] is None  # no trusted profile yet -> learner unbound
    assert body["agreement"] is None and body["checkpoints"] == []
    assert client.post("/api/learning/shadow", headers=tok["admin"]).status_code == 405
    adapt = client.get("/api/adaptation", headers=tok["viewer"]).json()
    assert "shadow_learner" in adapt


def test_challenger_lifecycle_endpoints_are_admin_gated_and_refuse_without_a_challenger(settings):
    client, tok, _ = client_with_tokens(settings)
    body = client.get("/api/learning/challenger", headers=tok["viewer"]).json()
    assert body["probation"] is None and body["evaluations"] == []
    req = {"benign_dataset_ids": ["hold"], "attack_dataset_ids": []}
    for role in ("viewer", "op", "claude"):
        r = client.post("/api/learning/challenger/evaluate", json=req, headers=tok[role])
        assert r.status_code == 403
        r = client.post(
            "/api/learning/challenger/ev-x/promote", json={"note": "ok!"}, headers=tok[role]
        )
        assert r.status_code == 403
    r = client.post("/api/learning/challenger/evaluate", json=req, headers=tok["admin"])
    assert r.status_code == 409 and "no trusted profile" in r.json()["detail"]
    r = client.post(
        "/api/learning/challenger/ev-x/promote", json={"note": "ok!"}, headers=tok["admin"]
    )
    assert r.status_code == 409 and "unknown evaluation" in r.json()["detail"]
    r = client.post(
        "/api/learning/challenger/rollback", json={"note": "undo"}, headers=tok["admin"]
    )
    assert r.status_code == 409


def test_geoip_endpoints_lookup_preview_and_real_country_tables(settings, tmp_path):
    import gzip

    from conftest import T0

    from afw.geoip import install

    settings = settings.model_copy(update={"api_tokens_file": tmp_path / "tokens.yaml"})
    client, tok, _ = client_with_tokens(settings)
    assert client.get("/api/geo/status", headers=tok["viewer"]).json()["loaded"] is False
    assert client.get("/api/geo/lookup/1.0.1.1", headers=tok["viewer"]).status_code == 503

    src = tmp_path / "dl.csv.gz"
    with gzip.open(src, "wt") as f:
        f.write("1.0.0.0,1.0.0.255,AU\n1.0.1.0,1.0.3.255,CN\n")
    # The API validates GeoIP freshness against the real clock, so use the current month's
    # release; a hardcoded release goes stale after 45 days and breaks this test.
    release = datetime.now(UTC).strftime("%Y-%m")
    install(src, settings.data_dir / "geo", release, "u", T0, min_ranges=1)
    client, tok, _ = client_with_tokens(settings)
    v = tok["viewer"]
    assert client.get("/api/geo/status", headers=v).json()["release"] == release
    assert client.get("/api/geo/lookup/1.0.1.1", headers=v).json()["country"] == "CN"
    assert client.get("/api/geo/lookup/10.77.10.10", headers=v).json()["country"] is None
    p = client.get("/api/geo/preview/cn", params={"direction": "inbound"}, headers=v).json()
    assert p["networks"] == 2 and p["lab_effect"].startswith("inbound: none")
    assert client.get("/api/geo/preview/XX", headers=v).status_code == 404
    assert client.get("/api/geo/status").status_code == 401
    real = {
        "kind": "geo_block",
        "target": {
            "type": "country",
            "country_code": "CN",
            "direction": "inbound",
            "simulated": False,
        },
        "duration_s": 600,
        "reason": "real country",
    }
    r = client.post("/api/policies", json=real, headers=tok["admin"])
    assert r.status_code == 200 and r.json()["state"] == "applied_unverified", r.text
    assert r.json()["verification"]["traffic_inbound"].startswith("n/a")

    # FW01's pull source: header with sha256 of the body, then the networks
    import hashlib

    fw = tok["fw"]
    r = client.get("/api/geo/enforcement/inbound", headers=fw)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
    head, body = r.text.split("\n", 1)
    assert body == "1.0.1.0/24\n1.0.2.0/23\n"
    assert head.endswith("sha256=" + hashlib.sha256(body.encode()).hexdigest())
    assert client.get("/api/geo/enforcement/outbound", headers=fw).text.startswith(
        "# afw-geo direction=outbound countries=- count=0"
    )
    # the firewall credential reads the country tables and nothing else
    assert client.get("/api/overview", headers=fw).status_code == 403
    assert client.get("/api/geo/status", headers=fw).status_code == 403
    assert client.get("/api/geo/enforcement/inbound").status_code == 401


def test_whoami_and_active_config_are_read_only_and_leak_no_secrets(settings, tmp_path):
    settings = settings.model_copy(update={"api_tokens_file": tmp_path / "tokens.yaml"})
    client, tok, _ = client_with_tokens(settings)
    assert client.get("/api/whoami").status_code == 401
    assert client.get("/api/config").status_code == 401
    assert client.get("/api/whoami", headers=tok["viewer"]).json() == {
        "name": "viewer",
        "role": "viewer",
    }
    assert client.get("/api/whoami", headers=tok["admin"]).json()["role"] == "admin"
    cfg = client.get("/api/config", headers=tok["viewer"])
    assert cfg.status_code == 200
    body = cfg.json()
    assert body["risk"]["block"] > body["risk"]["rate_limit"] > 0
    assert any(p["network"] == "10.77.50.0/24" for p in body["safety"]["protected"])
    assert body["safety"]["max_duration_s"] >= body["safety"]["max_auto_duration_s"]
    text = cfg.text.lower()
    assert "secret" not in text and "token" not in text and "password" not in text
    assert client.post("/api/config", headers=tok["admin"]).status_code == 405


def test_access_checks_are_admin_only_and_name_only(settings, tmp_path):
    """The access proof takes a configured target NAME only, and only from an admin."""
    settings = settings.model_copy(update={"api_tokens_file": tmp_path / "tokens.yaml"})
    client, tok, _c = client_with_tokens(settings)
    assert client.get("/api/access/targets", headers=tok["viewer"]).status_code == 200
    for path in ("/api/access/egress/google-dns", "/api/access/waf"):
        assert client.post(path, headers=tok["viewer"]).status_code == 403
        assert client.post(path, headers=tok["op"]).status_code == 403
    # an address or free-form host is never a valid target: exactly "unknown target"
    r = client.post("/api/access/egress/8.8.8.8", headers=tok["admin"])
    assert r.status_code == 404 and "unknown egress target" in r.text
    # the device is a name too: only a device that owns a probe agent can be asked
    for bad in ("10.77.50.10", "FW01", "usr01", "x;id"):
        r = client.post(f"/api/access/egress/google-dns?device={bad}", headers=tok["admin"])
        assert r.status_code == 404 and "no probe agent on this device" in r.text, bad
        r = client.post(f"/api/access/waf?device={bad}", headers=tok["admin"])
        assert r.status_code == 404, bad


def test_access_checks_run_and_are_audited(settings, tmp_path):
    settings = settings.model_copy(update={"api_tokens_file": tmp_path / "tokens.yaml"})
    client, tok, c = client_with_tokens(settings)
    probe = c.policy_service.probe
    probe.egress = {"google-dns": "US", "alidns-cn": "CN"}  # the in-memory lab's geography
    tg = client.get("/api/access/targets", headers=tok["viewer"]).json()
    assert set(tg["devices"]) == {"ATK01", "USR01"} and tg["available"] is True
    r = client.post("/api/access/egress/google-dns?device=ATK01", headers=tok["admin"])
    assert r.status_code == 200
    assert r.json()["result"] == "connected" and r.json()["source_device"] == "ATK01"
    r = client.post("/api/access/waf", headers=tok["admin"])
    assert r.status_code == 200 and r.json()["result"] == "connected"
    # with CN blocked outbound the same probe, from the same device, reports "blocked"
    probe.backend.state = probe.backend.state.model_copy(update={"geo_outbound": frozenset({"CN"})})
    r = client.post("/api/access/egress/alidns-cn", headers=tok["admin"])
    assert r.json()["result"] == "blocked"
    audit = {(e["action"], e["subject"]) for e in c.audit.recent(20)}
    assert ("access.egress", "google-dns") in audit and ("access.egress", "alidns-cn") in audit
    assert ("access.waf", "USR01") in audit


def test_a_busy_probe_answers_409_instead_of_queueing(settings, tmp_path):
    import threading
    import time as _t

    settings = settings.model_copy(update={"api_tokens_file": tmp_path / "tokens.yaml"})
    client, tok, c = client_with_tokens(settings)
    probe = c.policy_service.probe
    probe.egress = {"google-dns": "US"}
    started, release = threading.Event(), threading.Event()
    real = probe.egress_connects

    def slow(source, target):
        started.set()
        release.wait(5)
        return real(source, target)

    probe.egress_connects = slow
    out = {}
    t = threading.Thread(
        target=lambda: out.update(
            r=client.post("/api/access/egress/google-dns", headers=tok["admin"])
        )
    )
    t.start()
    assert started.wait(5)
    t0 = _t.monotonic()
    busy = client.post("/api/access/waf", headers=tok["admin"])
    assert busy.status_code == 409 and _t.monotonic() - t0 < 1  # refused at once, not queued
    # the diagnostics rate dict is not blocked by a slow probe either
    assert client.get("/api/diag/commands", headers=tok["viewer"]).status_code == 200
    release.set()
    t.join(5)
    assert out["r"].status_code == 200


def test_diagnostics_are_an_allow_list_admin_only_audited_and_rate_limited(settings, tmp_path):
    from afw.config import DiagConfig

    assert DiagConfig().enabled is False  # off unless a config turns it on

    settings = settings.model_copy(update={"api_tokens_file": tmp_path / "tokens.yaml"})
    client, tok, c = client_with_tokens(settings)
    run = "/api/diag/run"
    ok = {"device": "USR01", "command": "tcp", "target": "waf01-https"}
    assert client.get("/api/diag/commands", headers=tok["viewer"]).json()["enabled"] is True
    # role: viewers and operators cannot run anything
    for who in ("viewer", "op", "claude"):
        assert client.post(run, json=ok, headers=tok[who]).status_code == 403
    r = client.post(run, json=ok, headers=tok["admin"])
    assert r.status_code == 200 and r.json()["target"] == "waf01-https"
    # rate limit: an immediate second run is refused
    assert client.post(run, json=ok, headers=tok["admin"]).status_code == 429
    import time as _t

    _t.sleep(c.cfg.diag.min_interval_s + 0.1)

    refused = [
        {**ok, "command": "bash"},  # not a command
        {**ok, "command": "rm -rf /"},
        {**ok, "target": "8.8.8.8"},  # an address is never a target
        {**ok, "target": "waf01-https; id"},  # nor is text
        {**ok, "target": "$(id)"},
        {**ok, "extra": "x"},  # nowhere to put anything else
        {"device": "CTRL01", "command": "ping", "target": "waf01-https"},  # no shell on CTRL01
        {"device": "10.77.50.10", "command": "ping", "target": "waf01-https"},
    ]
    for body in refused:
        assert client.post(run, json=body, headers=tok["admin"]).status_code == 422, body
        _t.sleep(c.cfg.diag.min_interval_s + 0.05)
    # well-formed but not allowed: unknown name, or a command the device does not offer
    for body, code in [
        ({**ok, "target": "nope"}, 400),
        ({"device": "FW01", "command": "ping", "target": "waf01-https"}, 400),
        ({"device": "FW01", "command": "table_readback", "target": None}, 200),
        ({**ok, "target": None}, 400),
    ]:
        assert client.post(run, json=body, headers=tok["admin"]).status_code == code, body
        _t.sleep(c.cfg.diag.min_interval_s + 0.05)
    # every accepted run was audited
    assert any(e["action"] == "diag.run" for e in c.audit.recent(20))


def test_diagnostics_disabled_in_config_refuse_everything(settings, tmp_path):
    import yaml as _y

    cfg = _y.safe_load(settings.config.read_text())
    cfg["diag"] = {"enabled": False}
    path = tmp_path / "lab.yaml"
    path.write_text(_y.safe_dump(cfg))
    settings = settings.model_copy(update={"config": path, "api_tokens_file": tmp_path / "t.yaml"})
    client, tok, _ = client_with_tokens(settings)
    assert client.get("/api/diag/commands", headers=tok["viewer"]).json() == {
        "enabled": False,
        "devices": {},
        "targets": [],
        "timeout_s": 15.0,
    }
    ok = {"device": "USR01", "command": "tcp", "target": "waf01-https"}
    assert client.post("/api/diag/run", json=ok, headers=tok["admin"]).status_code == 409


def test_diag_passes_the_configured_timeout_and_survives_odd_agent_replies(settings, tmp_path):
    import time as _t

    settings = settings.model_copy(update={"api_tokens_file": tmp_path / "tokens.yaml"})
    client, tok, c = client_with_tokens(settings)
    probe = c.policy_service.probe
    seen = {}
    replies = iter(
        [
            {"output": "x", "exit": "not-a-number"},  # must not 500
            {"error": "agent_http_400"},  # a refusal, not "unavailable"
            None,  # unreachable agent: "unavailable"
        ]
    )

    def fake(source, command, target, timeout_s=15.0):
        seen["timeout"] = timeout_s
        return next(replies)

    probe.diag = fake
    body = {"device": "USR01", "command": "ping", "target": "cloudflare-dns"}
    got = []
    for _ in range(3):
        r = client.post("/api/diag/run", json=body, headers=tok["admin"])
        assert r.status_code == 200
        got.append(r.json())
        _t.sleep(c.cfg.diag.min_interval_s + 0.05)
    assert seen["timeout"] == c.cfg.diag.timeout_s  # the config value, not a constant
    assert got[0]["exit"] == 5
    assert got[1]["exit"] == 4 and got[1]["output"].startswith("refused by the agent")
    assert got[2]["exit"] == 3 and "unavailable" in got[2]["output"]


def test_labprobe_diag_separates_refused_from_unavailable(monkeypatch):
    from ipaddress import IPv4Address, IPv4Network

    import httpx

    from afw.enforcement.probe import LabProbe, ProbeAgent

    lp = LabProbe(
        [ProbeAgent(url="http://10.77.20.10:9180", owns=IPv4Network("10.77.20.0/24"), token="t")],
        IPv4Address("10.77.20.250"),
    )
    src = IPv4Address("10.77.20.10")
    seen = {}

    def reply(status, body=None):
        def get(url, **kw):
            seen.update(kw)
            return httpx.Response(status, json=body, request=httpx.Request("GET", url))

        return get

    monkeypatch.setattr(httpx, "get", reply(400, {"error": "x"}))
    assert lp.diag(src, "ping", "cf", 7.0) == {"error": "agent_http_400"}
    assert seen["timeout"] == 7.0
    monkeypatch.setattr(httpx, "get", reply(500))
    assert lp.diag(src, "ping", "cf") is None
    monkeypatch.setattr(httpx, "get", reply(200, {"output": "ok", "exit": 0}))
    assert lp.diag(src, "ping", "cf")["exit"] == 0
    assert lp.diag(IPv4Address("10.77.99.9"), "ping", "cf") is None  # no agent owns it


def test_probe_agent_urls_must_be_literal_ipv4():
    import pytest as _p
    from pydantic import ValidationError

    from afw.config import ProbeAgentConfig

    ok = ProbeAgentConfig(url="http://10.77.20.10:9180", owns="10.77.20.0/24", token_file="/x")
    assert ok.url.endswith(":9180")
    for bad in ("http://usr01:9180", "http://localhost:9180", "ftp://10.77.20.10", "10.77.20.10"):
        with _p.raises(ValidationError):
            ProbeAgentConfig(url=bad, owns="10.77.20.0/24", token_file="/x")
