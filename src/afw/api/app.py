"""REST API and dashboard host. All mutations go through PolicyService/LearningService."""

from __future__ import annotations

import contextlib
import os
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlparse

import psutil
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.gzip import GZipMiddleware

from afw import __version__
from afw.api.auth import Principal, Role, TokenStore, require
from afw.api.hardening import HardeningMiddleware
from afw.api.ops import readiness, render_metrics
from afw.assistant.chat import (
    AssistantUnavailable,
    ChatReply,
    ChatRequest,
    LocalModel,
    answer,
)
from afw.container import Container
from afw.domain.adaptation import Feedback, FeedbackLabel
from afw.domain.common import new_id, utcnow
from afw.domain.features import FEATURE_BY_NAME, FEATURE_NAMES
from afw.domain.policy import (
    InvalidTransition,
    OperatingMode,
    PolicyIntent,
    PolicyKind,
    PolicyOrigin,
    PolicyState,
    PolicyTarget,
    RateProfile,
)
from afw.geoip import GeoIpDatabase, country_preview
from afw.ml.inference import Strategy
from afw.policy.service import PolicyError
from afw.profiling.builder import diff_profiles
from afw.services.challenger import PromotionRefused
from afw.services.explain import explain_policy
from afw.services.learning import GateFailed

STATIC = Path(__file__).resolve().parent.parent / "dashboard" / "static"
Viewer = Annotated[Principal, Depends(require(Role.VIEWER))]
Operator = Annotated[Principal, Depends(require(Role.OPERATOR))]
Admin = Annotated[Principal, Depends(require(Role.ADMIN))]
Firewall = Annotated[Principal, Depends(require(Role.FIREWALL))]
_PROCESS = psutil.Process(os.getpid())
_STARTED = time.time()
DEMO_STATUS_TTL_S = 1.5


APP_ID = Field(default="rental", pattern=r"^[a-z0-9_-]{1,32}$")


class IntentRequest(BaseModel):
    kind: PolicyKind
    app_id: str = APP_ID
    target: PolicyTarget
    duration_s: int | None = Field(default=None, ge=1)
    rate_profile: RateProfile | None = None
    reason: str = Field(default="operator request", max_length=200)


class ModeRequest(BaseModel):
    mode: OperatingMode


class StrategyRequest(BaseModel):
    strategy: Strategy


class ReasonRequest(BaseModel):
    reason: str = Field(default="", max_length=200)


class FeedbackRequest(BaseModel):
    label: FeedbackLabel
    app_id: str = APP_ID
    source_ip: IPv4Address | None = None
    assessment_id: str | None = None
    policy_id: str | None = None
    note: str = Field(default="", max_length=500)


class CandidateRequest(BaseModel):
    since: datetime
    until: datetime
    attack_validation_ids: list[str] = Field(default=[], max_length=50)


class ReviewRequest(BaseModel):
    note: str = Field(min_length=3, max_length=500)


class ChallengerEvalRequest(BaseModel):
    app_id: str = APP_ID
    benign_dataset_ids: list[str] = Field(min_length=1, max_length=100)
    attack_dataset_ids: list[str] = Field(default=[], max_length=100)


def _intent(c: Container, req: IntentRequest, who: Principal) -> PolicyIntent:
    try:
        app = c.cfg.application(req.app_id)
    except StopIteration:
        raise HTTPException(404, "unknown app_id") from None
    return PolicyIntent(
        kind=req.kind,
        app_id=req.app_id,
        service=app.service,
        target=req.target,
        duration_s=req.duration_s,
        rate_profile=req.rate_profile,
        origin=PolicyOrigin.MCP if who.channel == "mcp" else PolicyOrigin.OPERATOR,
        requested_by=who.name,
        reason_codes=(req.reason,),
    )


def resources(c: Container) -> dict[str, Any]:
    vm = psutil.virtual_memory()
    with _PROCESS.oneshot():
        rss = _PROCESS.memory_info().rss
        cpu = _PROCESS.cpu_percent(interval=None)
    ticks = list(c.controller.tick_ms)
    return {
        "controller_rss_mb": round(rss / 2**20, 1),
        "controller_cpu_pct": cpu,
        "system_mem_available_mb": round(vm.available / 2**20),
        "system_mem_total_mb": round(vm.total / 2**20),
        "system_cpu_pct": psutil.cpu_percent(interval=None),
        "load_avg": os.getloadavg(),
        "tick_ms_p50": sorted(ticks)[len(ticks) // 2] if ticks else None,
        "tick_ms_max": max(ticks) if ticks else None,
        "uptime_s": round(time.time() - _STARTED),
        "tracked_sources": c.controller.windows.tracked_sources,
        "pending_joins": c.controller.correlator.pending,
    }


class DiagRequest(BaseModel):
    """Two enums and a configured target NAME: there is nowhere to put free-form text."""

    model_config = ConfigDict(extra="forbid")
    device: Literal["USR01", "ATK01", "FW01", "WAF01"]
    command: Literal["ping", "tcp", "traceroute", "curl_head", "table_readback"]
    target: str | None = Field(default=None, max_length=40, pattern=r"^[a-z0-9-]+$")


def create_app(c: Container) -> FastAPI:
    app = FastAPI(title="AI-Adaptive-Firewall", version=__version__)
    probe_slot = threading.Lock()  # one probe at a time; never waited for (busy -> 409)
    rate_lock = threading.Lock()  # guards only the tiny rate dict below
    app.state.c = c
    app.state.tokens = TokenStore(c.settings.api_tokens_file)
    # Responses are JSON and repetitive (the live page polls ~100-200 kB lists): compress them.
    app.add_middleware(GZipMiddleware, minimum_size=1024, compresslevel=5)
    app.add_middleware(
        HardeningMiddleware,
        rate_per_min=c.settings.api_rate_per_min,
        mutations_per_min=c.settings.api_mutations_per_min,
        auth_failures_per_min=c.settings.api_auth_failures_per_min,
        max_body_bytes=c.settings.api_max_body_bytes,
    )

    def known_app(app_id: str) -> str:
        if not any(a.app_id == app_id for a in c.cfg.applications):
            raise HTTPException(404, "unknown app_id")
        return app_id

    @app.exception_handler(PolicyError)
    @app.exception_handler(InvalidTransition)
    @app.exception_handler(GateFailed)
    @app.exception_handler(PromotionRefused)
    async def _conflict(_: Any, exc: Exception) -> JSONResponse:
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    # ------------------------------------------------------------- health
    @app.get("/api/health")
    def health(request: Request) -> dict[str, Any]:
        # Unauthenticated callers (load balancers, uptime probes) learn only liveness.
        # Mode, backends and model state need a viewer token.
        header = request.headers.get("authorization", "")
        who = (
            app.state.tokens.lookup(header.removeprefix("Bearer ").strip())
            if header.startswith("Bearer ")
            else None
        )
        if who is None or who.role < Role.VIEWER:
            return {"status": "ok", "version": __version__}
        rep = c.policy_service.last_report
        return {
            "status": "ok",
            "version": __version__,
            "mode": c.settings_repo.get_mode(),
            "strategy": c.controller.inference.strategy,
            "simulated_backends": c.simulated,
            "reconciled_since_start": c.policy_service.reconciled_since_start,
            "telemetry_degraded": c.controller.degraded(),
            "model_error": c.controller.model_error,
            "session_detector": c.controller.session_state,
            "backends": [o.model_dump(mode="json") for o in rep.observed] if rep else [],
            "last_reconcile": rep.at.isoformat() if rep else None,
        }

    @app.get("/api/readyz")
    def readyz(request: Request) -> JSONResponse:
        """Readiness. Anonymous callers learn only ready/not ready (HTTP 200/503)."""
        rep = readiness(c)
        header = request.headers.get("authorization", "")
        who = (
            app.state.tokens.lookup(header.removeprefix("Bearer ").strip())
            if header.startswith("Bearer ")
            else None
        )
        body: dict[str, Any] = (
            rep if who is not None and who.role >= Role.VIEWER else {"ready": rep["ready"]}
        )
        return JSONResponse(body, status_code=200 if rep["ready"] else 503)

    @app.get("/api/metrics", response_class=PlainTextResponse)
    def metrics(_: Viewer) -> PlainTextResponse:
        return PlainTextResponse(
            render_metrics(c, _STARTED, app.state.tokens.days_left(datetime.now(UTC))),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.get("/api/whoami")
    def whoami(who: Viewer) -> dict[str, str]:
        # Lets the dashboard show or hide controls; the server still enforces roles.
        return {"name": who.name, "role": who.role.name.lower()}

    @app.get("/api/config")
    def active_config(_: Viewer) -> dict[str, Any]:
        """The policy and safety configuration in force. Read-only; contains no secrets."""
        cfg = c.cfg
        return {
            "name": cfg.name,
            "mode": c.settings_repo.get_mode(),
            "strategy": c.controller.inference.strategy,
            "risk": cfg.risk.model_dump(mode="json"),
            "window": cfg.window.model_dump(mode="json"),
            "safety": {
                "protected": [
                    {"network": str(p.network), "reason": p.reason} for p in cfg.safety.protected
                ],
                "min_duration_s": cfg.safety.min_duration_s,
                "max_auto_duration_s": cfg.safety.max_auto_duration_s,
                "max_duration_s": cfg.safety.max_duration_s,
                "max_active_policies": cfg.safety.max_active_policies,
                "max_auto_actions_per_minute": cfg.safety.max_auto_actions_per_minute,
                "auto_kinds": sorted(k.value for k in cfg.safety.auto_kinds),
            },
            "services": [
                {"name": x.name, "address": str(x.address), "port": x.port} for x in cfg.services
            ],
            "applications": [
                {"app_id": a.app_id, "routes": len(a.routes)} for a in cfg.applications
            ],
        }

    @app.get("/api/overview")
    def overview(_: Viewer) -> dict[str, Any]:
        ctl = c.controller
        prof = ctl.inference.profile
        now = utcnow()
        live = sorted(
            (s for s in list(ctl.live.values()) if now - s.last_seen < timedelta(minutes=2)),
            key=lambda s: -s.risk.score,
        )[:25]
        active = c.policy_service.active()
        return {
            "mode": c.settings_repo.get_mode(),
            "strategy": ctl.inference.strategy,
            "profile": None
            if prof is None
            else {
                "app_id": prof.app_id,
                "version": prof.version,
                "hash": prof.content_hash[:12],
                "windows": prof.provenance.n_windows,
                "sources": prof.provenance.n_sources,
                "endpoints": len(prof.endpoints),
            },
            "models": [
                {
                    "detector": m.record.detector,
                    "version": m.record.version,
                    "threshold": m.record.threshold,
                    "sha256": m.record.artifact_sha256[:12],
                }
                for m in ctl.inference.models.values()
            ],
            "live_sources": [
                {
                    "source_ip": str(s.source_ip),
                    "last_seen": s.last_seen.isoformat(),
                    "risk": s.risk.score,
                    "band": s.risk.band,
                    "categories": s.risk.corroborating_categories,
                    "requests": s.features.n_requests,
                    "assessment_id": s.risk.assessment_id,
                    "detections": [
                        {
                            "detector": d.detector,
                            "score": d.score,
                            "threshold": d.threshold,
                            "anomalous": d.is_anomalous,
                            "pct": d.benign_percentile,
                        }
                        for d in s.detections
                    ],
                }
                for s in live
            ],
            "timeline": list(ctl.timeline)[-180:],
            "active_policies": [p.model_dump(mode="json") for p in active],
            "pending_approval": len(
                c.policies_repo.in_states(frozenset({PolicyState.PENDING_APPROVAL}))
            ),
            "telemetry": {**c.stats.snapshot(), "sensors": c.controller.sensor_health()},
            "telemetry_degraded": ctl.degraded(),
            "adaptation": ctl.drift.snapshot() if ctl.drift else None,
            "resources": resources(c),
            "geoip": _geo_status(),
        }

    # -------------------------------------------------------------- geoip
    def _geo_status() -> dict[str, Any]:
        if c.geoip is None:
            return {"loaded": False, "reason": c.geoip_error, "enforcement": _geo_enforcement()}
        return {**c.geoip.status(utcnow()), "enforcement": _geo_enforcement()}

    def _geo_enforcement() -> dict[str, Any]:
        g = c.geo_tables
        if g is None:
            return {"enabled": False}
        return {
            "enabled": True,
            **{
                d: {
                    "alias": g.alias(d),
                    "countries": list(lst.countries),
                    "networks": len(lst.networks),
                    "sha256": lst.sha256,
                }
                for d, lst in g.published.items()
            },
        }

    def _geo() -> GeoIpDatabase:
        if c.geoip is None:
            raise HTTPException(503, c.geoip_error or "no GeoIP database")
        return c.geoip

    # ------------------------------------------------------------ access checks
    # Operator-triggered proof that a restriction is real: one TCP connect made by a lab host's
    # probe agent to a target chosen BY NAME from the configured allow-list (ADR-036). The device is
    # also chosen by name and must own a configured probe agent; no address, port or command is
    # accepted from the caller.
    zone_device = {"10.77.10.0/24": "ATK01", "10.77.20.0/24": "USR01"}

    def _probe_devices() -> dict[str, IPv4Address]:
        """Device name -> the address its probe agent runs from (the agent URL's host)."""
        out: dict[str, IPv4Address] = {}
        if c.cfg.probes is None or c.policy_service.probe is None:
            return out
        for a in c.cfg.probes.agents:
            name = zone_device.get(str(a.owns))
            host = urlparse(a.url).hostname
            if name and host:
                out[name] = IPv4Address(host)
        return out

    @contextlib.contextmanager
    def _probe_slot() -> Iterator[None]:
        """One probe at a time, never waited for: a second caller is told it is busy."""
        if not probe_slot.acquire(blocking=False):
            raise HTTPException(409, "another probe is running; try again in a moment")
        try:
            yield
        finally:
            probe_slot.release()

    def _egress_cfg() -> Any:
        g = c.cfg.geo_enforcement
        if not g.enabled or c.policy_service.probe is None:
            raise HTTPException(503, "no egress probe configured")
        return g

    def _device_source(device: str) -> IPv4Address:
        src = _probe_devices().get(device)
        if src is None:
            raise HTTPException(404, "no probe agent on this device")
        return src

    @app.get("/api/access/targets")
    def access_targets(_: Viewer) -> dict[str, Any]:
        g = c.cfg.geo_enforcement
        rows = [
            {
                "name": n,
                "address": str(t.address),
                "port": t.port,
                "country": c.geoip.lookup(t.address) if c.geoip else None,
            }
            for n, t in g.egress_targets.items()
        ]
        devs = _probe_devices()
        return {
            "devices": {d: str(ip) for d, ip in devs.items()},
            "available": bool(g.enabled and devs),
            "targets": rows,
        }

    @app.post("/api/access/egress/{target}")
    def access_egress(target: str, who: Admin, device: str = "USR01") -> dict[str, Any]:
        g = _egress_cfg()
        t = g.egress_targets.get(target)
        if t is None:
            raise HTTPException(404, "unknown egress target")
        src = _device_source(device)
        probe = c.policy_service.probe
        assert probe is not None
        with _probe_slot():
            connected = probe.egress_connects(src, target)
        c.audit.record(
            who.name, "access.egress", target, {"device": device, "connected": connected}
        )
        return {
            "source": str(src),
            "source_device": device,
            "target": target,
            "address": str(t.address),
            "port": t.port,
            "country": c.geoip.lookup(t.address) if c.geoip else None,
            "result": "unavailable"
            if connected is None
            else ("connected" if connected else "blocked"),
            "at": utcnow().isoformat(),
        }

    @app.post("/api/access/waf")
    def access_waf(who: Admin, device: str = "USR01") -> dict[str, Any]:
        _egress_cfg()
        src = _device_source(device)
        probe = c.policy_service.probe
        assert probe is not None
        with _probe_slot():
            blocked = probe.source_blocked(src)
        c.audit.record(who.name, "access.waf", device, {"blocked": blocked})
        return {
            "source": str(src),
            "source_device": device,
            "target": "WAF01 https (protected app)",
            "result": "unavailable" if blocked is None else ("blocked" if blocked else "connected"),
            "at": utcnow().isoformat(),
        }

    # ------------------------------------------------------------- diagnostics
    # A fixed, read-only command set. No shell, no PTY, no free-form input: the request is two
    # enums plus a target NAME from config; hosts are reached only through their token-authenticated
    # probe agent (which holds its own copy of the target list); table read-backs reuse the
    # controller's own device reads. Admin-only, audited, rate-limited, timed out, output capped.
    diag_last: dict[str, float] = {}
    agent_cmds = ["ping", "tcp", "traceroute", "curl_head"]
    readback_devices = {"FW01": "opnsense", "WAF01": "waf"}

    def _diag_devices() -> dict[str, list[str]]:
        out = {d: list(agent_cmds) for d in _probe_devices()}
        for d in readback_devices:
            out[d] = ["table_readback"]
        return out

    @app.get("/api/diag/commands")
    def diag_commands(_: Viewer) -> dict[str, Any]:
        d = c.cfg.diag
        return {
            "enabled": d.enabled,
            "devices": _diag_devices() if d.enabled else {},
            "targets": [
                {"name": n, "address": str(t.address), "port": t.port} for n, t in d.targets.items()
            ],
            "timeout_s": d.timeout_s,
        }

    @app.post("/api/diag/run")
    def diag_run(req: DiagRequest, who: Admin) -> dict[str, Any]:
        d = c.cfg.diag
        if not d.enabled:
            raise HTTPException(409, "diagnostics are disabled in the controller config")
        allowed = _diag_devices().get(req.device)
        if allowed is None:
            raise HTTPException(404, "no diagnostics on this device")
        if req.command not in allowed:
            raise HTTPException(400, "that command is not on this device's allow-list")
        now = time.monotonic()
        with rate_lock:
            if now - diag_last.get(who.name, -1e9) < d.min_interval_s:
                raise HTTPException(429, "slow down: one diagnostic every few seconds")
            diag_last[who.name] = now
        t0 = time.monotonic()
        if req.command == "table_readback":
            text = _table_readback(req.device)
            shown, code, target = (
                f"read back {req.device} tables (no command is run on the device)",
                0,
                None,
            )
        else:
            if req.target is None or req.target not in d.targets:
                raise HTTPException(400, "target must be one of the configured names")
            tgt = d.targets[req.target]
            src = _device_source(req.device)
            probe = c.policy_service.probe
            assert probe is not None
            with _probe_slot():
                res = probe.diag(src, req.command, req.target, d.timeout_s)
            if res is None:
                text, code = "the probe agent did not answer (unavailable, not a result)", 3
            elif "error" in res:
                text, code = f"refused by the agent: {res['error']}", 4
            else:
                raw = res.get("exit")
                code = raw if isinstance(raw, int) and not isinstance(raw, bool) else 5
                text = str(res.get("output", ""))[: d.max_output_chars]
            shown = (
                f"{req.command} {req.target} ({tgt.address}:{tgt.port}) from {req.device} ({src})"
            )
            target = req.target
        c.audit.record(
            who.name,
            "diag.run",
            req.device,
            {"command": req.command, "target": target, "exit": code},
        )
        return {
            "device": req.device,
            "command": req.command,
            "target": target,
            "shown": shown,
            "output": text,
            "exit": code,
            "ms": round((time.monotonic() - t0) * 1000),
            "at": utcnow().isoformat(),
        }

    def _table_readback(device: str) -> str:
        rep = c.policy_service.last_report
        obs = next(
            (o for o in (rep.observed if rep else []) if o.backend == readback_devices[device]),
            None,
        )
        if obs is None:
            return "no read-back yet"
        lines = [f"reachable: {obs.reachable}", f"as of: {rep.at.isoformat() if rep else '?'}"]
        if device == "FW01":
            lines.append(
                f"blocked sources (pf table): {sorted(str(i) for i in obs.blocked_sources or [])}"
            )
            g = _geo_status().get("enforcement", {})
            for direction, alias in (("inbound", "AFW_GEO_IN"), ("outbound", "AFW_GEO_OUT")):
                e = g.get(direction) or {}
                lines.append(
                    f"{alias}: countries={e.get('countries', [])} networks={e.get('networks', '?')}"
                )
        else:
            lines.append(f"denied sources: {sorted(str(i) for i in obs.waf_denied_sources or [])}")
            lines.append(f"rate limited: {sorted(str(i) for i in (obs.rate_limited or {}))}")
            lines.append(f"rules revision: {obs.revision}")
        if obs.error:
            lines.append(f"error: {obs.error}")
        return "\n".join(lines) + "\n"

    @app.get("/api/geo/status")
    def geo_status(_: Viewer) -> dict[str, Any]:
        return _geo_status()

    @app.get("/api/geo/lookup/{ip}")
    def geo_lookup(_: Viewer, ip: IPv4Address) -> dict[str, Any]:
        return {"ip": str(ip), "country": _geo().lookup(ip), "database": _geo_status()}

    @app.get("/api/geo/preview/{country_code}")
    def geo_preview(
        _: Viewer,
        country_code: str,
        direction: Literal["inbound", "outbound", "both"] = "inbound",
    ) -> dict[str, Any]:
        seen = c.events.recent_sources(utcnow() - timedelta(hours=24))
        try:
            out = country_preview(_geo(), country_code, direction, seen, utcnow())
        except ValueError as exc:
            raise HTTPException(404, str(exc)) from exc
        if c.geo_tables is not None:
            out["enforcement"] = (
                "available: a real geo_block policy (simulated=false) is enforced on FW01 via "
                f"{c.geo_tables.cfg.inbound_alias}/{c.geo_tables.cfg.outbound_alias} (ADR-036)"
            )
        return out

    @app.get("/api/geo/enforcement/{direction}", response_class=PlainTextResponse)
    def geo_enforcement_list(
        _: Firewall, direction: Literal["inbound", "outbound"]
    ) -> PlainTextResponse:
        """FW01's pull source: the published networks of one direction (ADR-036)."""
        if c.geo_tables is None:
            raise HTTPException(404, "real-country enforcement is not enabled")
        return PlainTextResponse(c.geo_tables.published[direction].text(direction))

    # ------------------------------------------------------------ evidence
    @app.get("/api/events")
    def events(  # type: ignore[no-untyped-def]
        _: Viewer, limit: int = Query(100, ge=1, le=1000), source: IPv4Address | None = None
    ):
        return [o.model_dump(mode="json") for o in c.events.recent_observations(limit, source)]

    @app.get("/api/detections")
    def detections(_: Viewer, limit: int = Query(100, ge=1, le=1000), anomalous: bool = True):  # type: ignore[no-untyped-def]
        return [
            d.model_dump(mode="json")
            for d in c.analysis.recent_detections(limit, anomalous_only=anomalous)
        ]

    @app.get("/api/assessments")
    def assessments(  # type: ignore[no-untyped-def]
        _: Viewer,
        limit: int = Query(100, ge=1, le=1000),
        min_score: float = 0.0,
        source: IPv4Address | None = None,
    ):
        return [
            a.model_dump(mode="json")
            for a in c.analysis.recent_assessments(limit, min_score, source)
        ]

    @app.get("/api/assessments/{assessment_id}")
    def assessment(assessment_id: str, _: Viewer):  # type: ignore[no-untyped-def]
        a = c.analysis.get_assessment(assessment_id)
        if a is None:
            raise HTTPException(404, "not found")
        return a.model_dump(mode="json")

    @app.get("/api/sources/{ip}")
    def source(ip: IPv4Address, _: Viewer) -> dict[str, Any]:
        prof = c.controller.inference.profile
        feats = c.analysis.recent_features(utcnow() - timedelta(minutes=15), ip)
        baseline = (
            {
                n: {**prof.features[n].model_dump(), **FEATURE_BY_NAME[n].model_dump()}
                for n in FEATURE_NAMES
            }
            if prof
            else {}
        )
        return {
            "source_ip": str(ip),
            "baseline": baseline,
            "series": [
                {"t": f.window_end.isoformat(), "n": f.n_requests, **f.values} for f in feats
            ],
            "assessments": [
                a.model_dump(mode="json") for a in c.analysis.recent_assessments(50, 0, ip)
            ],
        }

    # ------------------------------------------------------------- policies
    @app.get("/api/policies")
    def policies(_: Viewer, limit: int = Query(100, ge=1, le=1000)):  # type: ignore[no-untyped-def]
        return [p.model_dump(mode="json") for p in c.policies_repo.recent(limit)]

    @app.get("/api/policies/{policy_id}")
    def policy(policy_id: str, _: Viewer):  # type: ignore[no-untyped-def]
        p = c.policies_repo.get(policy_id)
        if p is None:
            raise HTTPException(404, "not found")
        return p.model_dump(mode="json")

    @app.get("/api/policies/{policy_id}/explain")
    def explain(policy_id: str, _: Viewer) -> dict[str, Any]:
        p = c.policies_repo.get(policy_id)
        if p is None:
            raise HTTPException(404, "not found")
        return explain_policy(p, c.analysis, c.events)

    @app.post("/api/policies/simulate")
    def simulate(req: IntentRequest, who: Operator) -> dict[str, Any]:
        intent = _intent(c, req, who)
        v = c.policy_service.simulate(intent, degraded=c.controller.degraded())
        return {
            "valid": v.ok,
            "errors": v.errors,
            "notes": v.notes,
            "would_auto_apply": v.auto_eligible,
            "intent": intent.model_dump(mode="json"),
        }

    @app.post("/api/policies")
    def submit(req: IntentRequest, who: Operator):  # type: ignore[no-untyped-def]
        p = c.policy_service.submit(_intent(c, req, who), degraded=c.controller.degraded())
        return p.model_dump(mode="json")

    @app.post("/api/policies/{policy_id}/approve")
    def approve(policy_id: str, who: Operator):  # type: ignore[no-untyped-def]
        return c.policy_service.approve(policy_id, who.name).model_dump(mode="json")

    @app.post("/api/policies/{policy_id}/reject")
    def reject(policy_id: str, req: ReasonRequest, who: Operator):  # type: ignore[no-untyped-def]
        return c.policy_service.reject(policy_id, who.name, req.reason).model_dump(mode="json")

    @app.post("/api/policies/{policy_id}/revoke")
    def revoke(policy_id: str, req: ReasonRequest, who: Operator):  # type: ignore[no-untyped-def]
        return c.policy_service.revoke(policy_id, who.name, req.reason).model_dump(mode="json")

    @app.post("/api/mode")
    def set_mode(req: ModeRequest, who: Admin) -> dict[str, str]:
        if req.mode is OperatingMode.AUTO and not c.policy_service.reconciled_since_start:
            raise HTTPException(409, "cannot enable automatic mode before state is reconciled")
        c.settings_repo.set_mode(req.mode, who.name)
        c.audit.record(who.name, "mode.set", req.mode.value, {})
        return {"mode": req.mode.value}

    @app.post("/api/strategy")
    def set_strategy(req: StrategyRequest, who: Admin) -> dict[str, str]:
        c.controller.set_strategy(req.strategy)
        c.audit.record(who.name, "strategy.set", req.strategy.value, {})
        return {"strategy": req.strategy.value}

    # ------------------------------------------------------ learning/adaptation
    @app.get("/api/profiles")
    def profiles(_: Viewer):  # type: ignore[no-untyped-def]
        return [p.model_dump(mode="json") for p in c.profiles.list()]

    @app.get("/api/profiles/{app_id}/diff")
    def profile_diff(app_id: str, _: Viewer, a: int, b: int):  # type: ignore[no-untyped-def]
        pa, pb = c.profiles.get(app_id, a), c.profiles.get(app_id, b)
        if pa is None or pb is None:
            raise HTTPException(404, "profile not found")
        return diff_profiles(pa, pb).model_dump(mode="json")

    @app.get("/api/models")
    def models(_: Viewer):  # type: ignore[no-untyped-def]
        return [m.model_dump(mode="json") for m in c.models.list()]

    @app.get("/api/adaptation")
    def adaptation(_: Viewer, app_id: str = "rental") -> dict[str, Any]:
        return {
            "monitor": c.controller.drift.snapshot() if c.controller.drift else None,
            "drift_reports": [d.model_dump(mode="json") for d in c.adaptation.recent_drift()],
            "evaluations": [
                {**e.model_dump(mode="json"), "passed": e.passed}
                for e in c.adaptation.evaluations(app_id)
            ],
            "feedback": [f.model_dump(mode="json") for f in c.adaptation.feedback(app_id)][:100],
            "shadow_learner": c.controller.shadow.snapshot() if c.controller.shadow else None,
        }

    @app.get("/api/network")
    def network(_: Viewer, limit: int = Query(100, ge=1, le=1000)) -> dict[str, Any]:
        """N1/N2 network view (SHADOW: verdicts are not used by any decision)."""
        ctl = c.controller
        counts = ctl.stats.snapshot()["counts"]
        assert isinstance(counts, dict)
        verdicts = list(ctl.net_verdicts)[-min(limit, 500) :]
        return {
            "mode": "shadow (not used for decisions)",
            "events": {
                k: v for k, v in counts.items() if k.startswith(("net_", "duplicate_net", "pf_"))
            },
            "windows": {
                "tracked_sources": ctl.net_windows.tracked_sources,
                "too_late": ctl.net_windows.too_late,
                "dropped": ctl.net_windows.dropped,
            },
            "detector": {
                "calibrated_on": ctl.net_detector.n_calibration,
                "calibration_error": ctl.net_calibration_error,
                "effective_thresholds": ctl.net_detector.effective(),
            },
            "recent": [v.__dict__ for v in reversed(verdicts)],
            # pf blocks of protected sources (lateral-movement evidence, shadow only)
            "protected_blocked": [
                b.model_dump(mode="json")
                for b in reversed(list(ctl.protected_blocks)[-min(limit, 500) :])
            ],
        }

    @app.get("/api/sessions")
    def sessions(_: Viewer, limit: int = Query(50, ge=1, le=200)) -> dict[str, Any]:
        """Sources whose session is unlike any legitimate user's (ADR-056), since the last start."""
        ctl = c.controller
        return {
            "state": ctl.session_state,
            "threshold": ctl.sessions.model.threshold if ctl.sessions else None,
            "sightings": [
                {
                    "source_ip": str(s.source_ip),
                    "first_seen": s.first_seen.isoformat(),
                    "last_seen": s.last_seen.isoformat(),
                    "score": s.strongest.score,
                    "drivers": [name for name, _ in s.strongest.drivers],
                    "repeats_other_evidence": not s.strongest.independent,
                }
                for s in reversed(list(ctl.session_sightings.values())[-limit:])
            ],
        }

    @app.get("/api/learning/shadow")
    def shadow_learning(
        _: Viewer, app_id: str = "rental", limit: int = Query(200, ge=1, le=1000)
    ) -> dict[str, Any]:
        """Online challenger (shadow only): state, gate outcomes, champion-vs-challenger."""
        sh = c.controller.shadow
        repo = sh.repo if sh else None
        scores = repo.shadow(app_id, min(limit, 1000)) if repo else []
        valid = [s for s in scores if s.challenger_warm]
        return {
            "status": sh.snapshot() if sh else None,
            "agreement": None
            if not valid
            else {
                "windows": len(valid),
                "both_normal": sum(
                    1 for s in valid if not s.champion_anomalous and not s.challenger_anomalous
                ),
                "champion_only_anomalous": sum(
                    1 for s in valid if s.champion_anomalous and not s.challenger_anomalous
                ),
                "challenger_only_anomalous": sum(
                    1 for s in valid if s.challenger_anomalous and not s.champion_anomalous
                ),
                "both_anomalous": sum(
                    1 for s in valid if s.champion_anomalous and s.challenger_anomalous
                ),
                "note": "challenger flags use the champion threshold; the calibrated "
                "threshold is set by a promotion-gate evaluation",
            },
            "recent_shadow": [s.model_dump(mode="json") for s in scores[:50]],
            "recent_learned": [w.model_dump(mode="json") for w in repo.learned(app_id, 50)]
            if repo
            else [],
            "checkpoints": [k.model_dump(mode="json") for k in repo.checkpoints(app_id)]
            if repo
            else [],
        }

    @app.get("/api/learning/challenger")
    def challenger_status(_: Viewer, app_id: str = "rental") -> dict[str, Any]:
        """Promotion-gate evaluations and the probation of a promoted challenger."""
        return c.challenger.snapshot(app_id)

    @app.post("/api/learning/challenger/evaluate")
    def challenger_evaluate(req: ChallengerEvalRequest, who: Admin) -> dict[str, Any]:
        known_app(req.app_id)
        ev = c.challenger.evaluate(
            req.app_id, req.benign_dataset_ids, req.attack_dataset_ids, who.name
        )
        return {**ev.model_dump(mode="json"), "passed": ev.passed}

    @app.post("/api/learning/challenger/{evaluation_id}/promote")
    def challenger_promote(
        evaluation_id: str, req: ReviewRequest, who: Admin, app_id: str = "rental"
    ) -> dict[str, Any]:
        known_app(app_id)
        rec = c.challenger.promote(app_id, evaluation_id, who.name, req.note)
        c.controller.reload()
        return {"active_hst": rec.version, "threshold": rec.threshold}

    @app.post("/api/learning/challenger/rollback")
    def challenger_rollback(
        req: ReviewRequest, who: Admin, app_id: str = "rental"
    ) -> dict[str, Any]:
        known_app(app_id)
        rec = c.challenger.rollback(app_id, who.name, req.note)
        c.controller.reload()
        return {"active_hst": rec.version, "threshold": rec.threshold}

    @app.post("/api/feedback")
    def feedback(req: FeedbackRequest, who: Operator) -> dict[str, str]:
        fb = Feedback(
            feedback_id=new_id("fb"),
            created_at=utcnow(),
            author=who.name,
            **req.model_dump(),
        )
        c.adaptation.add_feedback(fb)
        c.audit.record(who.name, "feedback.add", fb.feedback_id, {"label": fb.label.value})
        if c.controller.drift:
            c.controller.drift.note_feedback(fb.label)
        if fb.label is FeedbackLabel.TRUE_POSITIVE and fb.source_ip:
            c.controller.reputation.taint(fb.source_ip, fb.created_at, "operator_feedback")
        return {"feedback_id": fb.feedback_id}

    @app.post("/api/profiles/{app_id}/candidates")
    def candidate(app_id: str, req: CandidateRequest, who: Operator) -> dict[str, Any]:
        known_app(app_id)
        tainted = c.controller.reputation.tainted_sources(utcnow())
        res = c.learning.build_candidate(
            app_id, req.since, req.until, tainted, req.attack_validation_ids
        )
        c.audit.record(who.name, "profile.build_candidate", app_id, {"v": res.profile.version})
        trusted = c.profiles.trusted(app_id)
        return {
            "profile_version": res.profile.version,
            "evaluation": {
                **res.evaluation.model_dump(mode="json"),
                "passed": res.evaluation.passed,
            },
            "diff": diff_profiles(trusted, res.profile).model_dump(mode="json")
            if trusted
            else None,
        }

    @app.post("/api/profiles/{app_id}/{version}/promote")
    def promote(app_id: str, version: int, req: ReviewRequest, who: Admin) -> dict[str, Any]:
        known_app(app_id)
        prof = c.learning.promote(app_id, version, who.name, req.note)
        c.controller.reload()
        return {"trusted_version": prof.version}

    @app.post("/api/profiles/{app_id}/{version}/rollback")
    def rollback(app_id: str, version: int, req: ReviewRequest, who: Admin) -> dict[str, Any]:
        known_app(app_id)
        prof = c.learning.rollback(app_id, version, who.name, req.note)
        c.controller.reload()
        return {"trusted_version": prof.version}

    @app.post("/api/profiles/{app_id}/{version}/reject")
    def reject_profile(app_id: str, version: int, req: ReviewRequest, who: Admin):  # type: ignore[no-untyped-def]
        known_app(app_id)
        return c.learning.reject(app_id, version, who.name, req.note).model_dump(mode="json")

    # ----------------------------------------------------------- experiments
    @app.get("/api/experiments")
    def experiments(_: Viewer, name: str | None = None):  # type: ignore[no-untyped-def]
        return c.experiments.list(name)

    @app.get("/api/audit")
    def audit(_: Viewer, limit: int = Query(100, ge=1, le=1000)):  # type: ignore[no-untyped-def]
        return c.audit.recent(limit)

    @app.get("/api/audit/verify")
    def audit_verify(_: Viewer) -> dict[str, Any]:
        """Recompute the audit hash chain (ADR-053)."""
        return c.audit.verify()

    @app.get("/api/resources")
    def res(_: Viewer) -> dict[str, Any]:
        return resources(c)

    # ------------------------------------------------------------- assistant
    # It reads and prepares; it never changes anything (ADR-059). Confirmed actions arrive at the
    # normal routes with the person's own token.
    s = c.settings
    app.state.model = LocalModel(s.assistant_url, s.assistant_key_file) if s.assistant_url else None

    @app.get("/api/assistant")
    def assistant_status(_: Viewer) -> dict[str, bool]:
        model = app.state.model
        return {"configured": model is not None, "ready": model is not None and model.ready()}

    @app.post("/api/assistant")
    def assistant_chat(req: ChatRequest, who: Viewer) -> ChatReply:
        if app.state.model is None:
            raise HTTPException(503, "The assistant is not set up on this controller.")
        try:
            return answer(c, who, req.messages, app.state.model.complete)
        except AssistantUnavailable as exc:
            raise HTTPException(503, str(exc)) from exc

    # ------------------------------------------------------------------ demo
    # Admin-triggered live demo attacks (ADR-046). Disabled by default
    # (demo.enabled: false); see afw.demo.trigger. Never reachable via MCP.
    @app.get("/api/demo/config")
    def demo_config(_: Viewer) -> dict[str, Any]:
        return {"enabled": c.cfg.demo.enabled, "scenarios": list(c.cfg.demo.scenarios)}

    # Every open dashboard polls the status, and each miss is an SSH login to the host.
    demo_lock = threading.Lock()
    demo_cache: tuple[float, dict[str, Any]] | None = None

    def demo_changed() -> None:
        nonlocal demo_cache
        demo_cache = None

    @app.get("/api/demo/status")
    def demo_status(_: Viewer) -> dict[str, Any]:
        from afw.demo.trigger import status

        nonlocal demo_cache
        with demo_lock:
            if demo_cache is None or time.monotonic() - demo_cache[0] > DEMO_STATUS_TTL_S:
                demo_cache = (time.monotonic(), status(c.cfg.demo).to_dict())
            return demo_cache[1]

    @app.post("/api/demo/start/{scenario_id}")
    def demo_start(scenario_id: str, who: Admin) -> dict[str, Any]:
        from afw.demo.trigger import DemoDisabled, DemoRefused, start

        try:
            result = start(c.cfg.demo, scenario_id)
        except DemoDisabled as exc:
            raise HTTPException(409, str(exc)) from exc
        except DemoRefused as exc:
            raise HTTPException(400, str(exc)) from exc
        demo_changed()
        c.audit.record(who.name, "demo.start", scenario_id, result.to_dict())
        return result.to_dict()

    @app.post("/api/demo/abort")
    def demo_abort(who: Admin) -> dict[str, Any]:
        from afw.demo.trigger import DemoDisabled, abort

        try:
            result = abort(c.cfg.demo)
        except DemoDisabled as exc:
            raise HTTPException(409, str(exc)) from exc
        demo_changed()
        c.audit.record(who.name, "demo.abort", "", result.to_dict())
        return result.to_dict()

    # ------------------------------------------------------------- dashboard
    if STATIC.exists():
        app.mount("/static", StaticFiles(directory=STATIC), name="static")

        @app.get("/", include_in_schema=False)
        def index() -> FileResponse:
            return FileResponse(STATIC / "index.html")

    return app
