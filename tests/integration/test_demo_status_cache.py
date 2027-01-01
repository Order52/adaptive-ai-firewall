"""Many open dashboards must not turn into many SSH logins on the host."""

from __future__ import annotations

from unittest.mock import patch

from test_api_security import _build

from afw.api import app as api
from afw.demo.trigger import DemoResult


def test_status_is_shared_briefly_and_refreshed_after_a_start(settings, tmp_path, monkeypatch):
    client, tokens, c, _ = _build(settings, tmp_path)
    c.cfg = c.cfg.model_copy(update={"demo": c.cfg.demo.model_copy(update={"enabled": True})})
    with (
        patch("afw.demo.trigger.status", return_value=DemoResult("idle", {})) as status,
        patch("afw.demo.trigger.start", return_value=DemoResult("starting", {})),
    ):

        def poll():
            return client.get("/api/demo/status", headers=tokens["viewer"]).json()["state"]

        assert [poll() for _ in range(10)] == ["idle"] * 10
        assert status.call_count == 1
        status.return_value = DemoResult("running", {})
        r = client.post("/api/demo/start/web-sqli-probe", json={}, headers=tokens["admin"])
        assert r.status_code == 200
        assert poll() == "running"  # not the cached "idle"
        monkeypatch.setattr(api, "DEMO_STATUS_TTL_S", -1)
        poll()
        assert status.call_count == 3
