"""The closed-loop controller runtime.

ingest ─► correlate ─► windows ─► inference ─► correlation/risk ─► decision ─► policy service
                                     │                                   │
                                     └──────► shadow adaptation ◄────────┘ (reputation)
"""

from __future__ import annotations

import json
import queue
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path
from typing import Any

import structlog

from afw.config import LabConfig
from afw.correlation.auth import AuthTracker
from afw.correlation.engine import CorrelationEngine
from afw.domain.common import utcnow
from afw.domain.detection import DetectionResult, DetectorKind
from afw.domain.events import HttpObservation
from afw.domain.features import FeatureVector
from afw.domain.network import BlockedConnection, NetKind, NetworkEvent
from afw.domain.policy import Policy, PolicyKind, SourceTarget
from afw.domain.risk import EvidenceCategory, RiskAssessment, RiskBand
from afw.features.extract import EndpointCatalog
from afw.features.network import NetworkWindows
from afw.features.windows import SlidingWindows
from afw.ml.inference import InferenceEngine, Strategy
from afw.ml.network_detector import NetworkNovelty, NetworkVerdict
from afw.ml.session import SessionFinding, SessionModel, SessionSighting, SessionTracker
from afw.persistence.repositories import (
    SqlAdaptationRepository,
    SqlAnalysisRepository,
    SqlEventRepository,
)
from afw.policy.decision import DecisionEngine, LoginContext
from afw.policy.service import PolicyService
from afw.profiling.adaptation import DriftMonitor, PersistentReputation, SourceReputation
from afw.services.challenger import ChallengerLifecycle
from afw.services.learning import LearningService
from afw.services.shadow import ShadowLearner
from afw.telemetry.correlator import RequestCorrelator, to_ids_alert
from afw.telemetry.parsers.lines import (
    ParseError,
    classify,
    is_network_event,
    parse_app,
    parse_filterlog,
    parse_suricata,
    parse_suricata_net,
    parse_waf_access,
    parse_waf_audit,
)
from afw.telemetry.receiver import Line
from afw.telemetry.routes import RouteMatcher
from afw.telemetry.stats import TelemetryStats

log = structlog.get_logger(__name__)

_NON_BEHAVIOUR = frozenset(
    {EvidenceCategory.WAF, EvidenceCategory.AUTH, EvidenceCategory.IDS, EvidenceCategory.HISTORY}
)
NET_PENDING_MAX = 50_000  # network events buffered between ticks (~1 s of a busy feed x 100)
CLOCK_STEP = timedelta(seconds=2)
LATE_AFTER = timedelta(seconds=60)  # older web records come from a replay or a backlog
CATCHING_UP_S = 10.0  # a sensor that sent an old record this recently is still behind
REFILL_S = 0.25  # a sender that had to wait needs 0.1 to 0.2 s before its next lines arrive
DRAIN_S = 0.8  # longest time one round spends on waiting lines before it assesses
MAX_SIGHTINGS = 200
SIGHTING_GAP = timedelta(minutes=5)  # quiet for longer: a new sighting
IDS_ONLY_EVERY = timedelta(seconds=60)
HEARTBEAT_STALE_S = (
    150  # sensors send one every 30 s  # re-assess an IDS-only source at most this often
)
WATCH_RETENTION = timedelta(days=7)
# Risk assessments are the long-lived audit trail; policies and feedback keep the ones they cite.
ASSESSMENT_RETENTION = timedelta(days=90)
_ROLE_OF_KIND = {
    "afw-waf-access": "waf",
    "afw-waf-audit": "waf",
    "afw-app": "app",
    "suricata": "ids",
    "filterlog": "ids",  # FW01's pf log, on the IDS sensor's channel
}


@dataclass
class LiveSource:
    source_ip: IPv4Address
    app_id: str
    last_seen: datetime
    risk: RiskAssessment
    features: FeatureVector
    detections: list[DetectionResult] = field(default_factory=list)


class Controller:
    def __init__(
        self,
        cfg: LabConfig,
        stats: TelemetryStats,
        events: SqlEventRepository,
        analysis: SqlAnalysisRepository,
        adaptation: SqlAdaptationRepository,
        learning: LearningService,
        policies: PolicyService,
        clock: Callable[[], datetime] = utcnow,
        reputation: PersistentReputation | SourceReputation | None = None,
        shadow: ShadowLearner | None = None,
        lifecycle: ChallengerLifecycle | None = None,
    ) -> None:
        self.cfg = cfg
        self.stats = stats
        self.events = events
        self.analysis = analysis
        self.assessment_retention = ASSESSMENT_RETENTION
        self.adaptation_repo = adaptation
        self.learning = learning
        self.policies = policies
        self.clock = clock
        self.app_id = cfg.applications[0].app_id
        matchers = {a.app_id: RouteMatcher(r.route for r in a.routes) for a in cfg.applications}
        self.correlator = RequestCorrelator(
            default_app=self.app_id,
            matchers=matchers,
            stats=stats,
            join_wait_s=cfg.telemetry.join_wait_s,
        )
        self.inference = InferenceEngine()
        self.inference.strategy = Strategy(cfg.initial_strategy)
        # A3: account-aware login evidence over the observation stream
        self.auth = AuthTracker(cfg.application(self.app_id).login_routes())
        self.correlation = CorrelationEngine(cfg.risk, auth=self.auth)
        self.decisions = DecisionEngine(cfg)
        self.reputation = reputation or SourceReputation()
        self.shadow = shadow
        self.lifecycle = lifecycle
        self.windows = SlidingWindows(
            cfg.window, EndpointCatalog(frozenset(), frozenset(), frozenset())
        )
        self.drift: DriftMonitor | None = None
        self.live: dict[IPv4Address, LiveSource] = {}
        self.timeline: deque[dict[str, object]] = deque(maxlen=720)
        self.lines: queue.Queue[Line] | None = None
        self._behind_at: float | None = None
        self._stop = threading.Event()
        self._next_round = threading.Event()  # set: more lines are waiting, do not pause
        self._backlog = False
        self._threads: list[threading.Thread] = []
        self.policies.on_enforced = self._on_enforced
        self.last_tick: datetime | None = None
        self.last_tick_mono: float | None = None
        self.tick_ms: deque[float] = deque(maxlen=120)
        # N1: network events are buffered and stored once per tick (one transaction)
        self._net_pending: list[NetworkEvent] = []
        # N2: residual network behaviour, assessed in SHADOW (recorded and shown, not
        # used by any decision until validated on real benign and attack data)
        self.net_windows = NetworkWindows((s.address, s.port) for s in cfg.services)
        self.net_detector = NetworkNovelty()
        self.net_verdicts: deque[NetworkVerdict] = deque(maxlen=500)
        # pf blocks of protected (server/management) sources: shadow evidence only
        self.protected_blocks: deque[BlockedConnection] = deque(maxlen=500)
        self._drop_samples: deque[tuple[float, int]] = deque(maxlen=1000)
        self._ids_only_at: dict[IPv4Address, datetime] = {}
        self._started_at: float | None = None  # set by start(): heartbeats expected
        self.model_error: str | None = None  # trusted models could not be loaded
        self.net_calibration_error: str | None = None
        self.sessions: SessionTracker | None = None  # ADR-056; None: no model installed
        self.session_error: str | None = None
        self.session_sightings: dict[IPv4Address, SessionSighting] = {}  # newest last; in memory

    # ------------------------------------------------------------ model state
    def load_net_calibration(self, path: Path) -> None:
        """Calibrated network-novelty levels (shadow). Missing: ceilings only. Unreadable
        or for another schema: ceilings only, and the reason is shown in /api/network."""
        if not path.exists():
            return
        try:
            self.net_detector.load(json.loads(path.read_text()))
            self.net_calibration_error = None
        except (OSError, ValueError, KeyError, TypeError) as exc:
            self.net_calibration_error = str(exc)
            log.error("net_calibration_load_failed", path=str(path), error=str(exc))

    @property
    def session_state(self) -> str:
        if self.session_error is not None:
            return self.session_error
        if self.sessions is None:
            return "off"
        return "acting" if self.cfg.safety.session_rate_limit else "observing"

    def load_session_model(self, path: Path) -> None:
        """Missing: the detector is off. Unusable: off too, and the reason is shown in health."""
        if not path.exists():
            return
        try:
            self.sessions = SessionTracker(SessionModel.from_json(json.loads(path.read_text())))
            self.session_error = None
        except (
            OSError,
            ArithmeticError,
            LookupError,
            ValueError,
            TypeError,
            AttributeError,
        ) as exc:
            self.sessions = None
            self.session_error = str(exc)
            log.error("session_model_load_failed", path=str(path), error=str(exc))

    def reload(self) -> bool:
        try:
            loaded = self.learning.load_active(self.app_id)
        except (OSError, ValueError, TypeError) as exc:
            # A trusted model that fails its integrity check is never used, and the
            # previous in-memory models are dropped too (the registry no longer trusts
            # them): detection runs without behavioural models, evidence is degraded so
            # automation pauses, and health shows why. The controller itself keeps
            # running (telemetry, reconciliation, API) instead of crash-looping.
            self.model_error = str(exc)
            self.inference.load_nothing()
            log.error("model_load_failed", app=self.app_id, error=self.model_error)
            return False
        self.model_error = None
        if loaded is None:
            log.warning("no_trusted_profile", app=self.app_id)
            return False
        profile, models = loaded
        self.inference.load(profile, models)
        self.windows.set_catalog(self.learning.catalog(self.app_id, profile))
        for m in models:
            self.correlation.set_score_span(m.record.detector, m.record.benign_score_quantiles)
        if self.shadow is not None:
            hst = next(
                (m for m in models if m.record.detector is DetectorKind.HALF_SPACE_TREES), None
            )
            self.shadow.reload(profile, hst)
        if self.drift is None:
            self.drift = DriftMonitor(profile)
        else:
            self.drift.reset(profile)
        log.info(
            "models_loaded", profile=profile.version, models=[m.record.version for m in models]
        )
        return True

    def set_strategy(self, strategy: Strategy) -> None:
        self.inference.strategy = strategy

    # ---------------------------------------------------------------- ingest
    def ingest_line(self, sender: IPv4Address, line: str, role: str | None = None) -> None:
        """``role`` is the mTLS-authenticated sensor role of the channel, if any."""
        try:
            kind, payload = classify(line)
            if kind == "afw-heartbeat":
                # Liveness only counts on an authenticated channel (M5).
                if role is None:
                    self.stats.inc("heartbeat_unauthenticated")
                else:
                    self.stats.seen(f"heartbeat:{role}")
                return
            if role is not None and _ROLE_OF_KIND.get(kind) != role:
                # An authenticated sensor may only speak for itself (ADR-029).
                self.stats.inc("role_mismatch")
                return
            authed = {"authenticated": role is not None}
            match kind:
                case "afw-waf-access":
                    rec = parse_waf_access(payload, sender).model_copy(
                        update={**authed, "received_at": self.clock()}
                    )
                    self.correlator.add_access(rec, late=self._late(rec.observed_at, role))
                    self.stats.seen("waf")
                case "afw-waf-audit":
                    audit = parse_waf_audit(payload).model_copy(update=authed)
                    # The WAF stamps this one when the request begins. A client that sends its
                    # request slowly must not make the sensor look behind.
                    self.correlator.add_audit(audit, late=self._is_old(audit.observed_at))
                    self.stats.seen("waf_audit")
                case "afw-app":
                    app = parse_app(payload).model_copy(update=authed)
                    self.correlator.add_app(app, late=self._late(app.observed_at, role))
                    self.stats.seen("app")
                case "suricata" if is_network_event(payload):
                    ev = parse_suricata_net(payload, sensor_id=str(sender)).model_copy(
                        update={"received_at": self.clock()}
                    )
                    if ev.kind is not NetKind.FLOW:  # a flow is reported long after it ended
                        self._late(ev.observed_at, role)
                    self.stats.seen("ids_net")
                    self.stats.inc(f"net_{ev.kind.value}")
                    if len(self._net_pending) < NET_PENDING_MAX:
                        self._net_pending.append(ev)
                    else:
                        self.stats.inc("net_overflow")  # bounded memory; counted, not silent
                case "suricata":
                    alert = to_ids_alert(
                        parse_suricata(payload, sensor_id=str(sender)), self.clock()
                    )
                    self._late(alert.observed_at, role)
                    self.stats.seen("ids")
                    self.stats.inc("ids_authenticated" if role else "ids_unauthenticated")
                    if not self.events.add_ids_alerts([alert]):
                        self.stats.inc("duplicate_ids_event")  # replayed line: count once
                        return
                    self.correlation.add_ids(alert)
                    self.reputation.taint(alert.src_ip, alert.observed_at, "ids_alert")
                case "filterlog":
                    self._pf_block(payload, sender)
                case _:
                    self.stats.inc("ignored")
        except ParseError as exc:
            self.stats.inc(f"parse_error:{exc.reason}")

    def _pf_block(self, payload: dict[str, Any], sender: IPv4Address) -> None:
        blk = parse_filterlog(payload, str(sender), self.clock())
        if blk is None:
            self.stats.inc("pf_other")  # passes, outbound, IPv6: not used
            return
        reason = next(
            (p.reason for p in self.cfg.safety.protected if blk.src_ip in p.network), None
        )
        if reason is None:
            # a client's blocked attempt: Suricata already sees it as a failed flow
            self.stats.inc("pf_block_client")
            return
        self.stats.inc("pf_block_protected")
        self.protected_blocks.append(blk.model_copy(update={"source_reason": reason}))
        log.warning(
            "protected_source_blocked",
            src=str(blk.src_ip),
            dst=str(blk.dst_ip),
            proto=blk.proto,
            dst_port=blk.dst_port,
            iface=blk.iface,
            source=reason,
        )

    def _flush_net(self) -> list[NetworkEvent]:
        if not self._net_pending:
            return []
        batch, self._net_pending = self._net_pending, []
        added = self.events.add_net_events(batch)
        if len(added) < len(batch):
            self.stats.inc("duplicate_net_event", len(batch) - len(added))
        return added

    def ingest_observations(self, obs: list[HttpObservation]) -> None:
        """Feed already-normalized observations (offline replay of recorded runs)."""
        for o in self.events.add_observations(obs):
            self._accept(o)

    def _accept(self, o: HttpObservation) -> None:
        """Every stored observation reaches the windows and the login tracker."""
        self.windows.add(o)
        self.auth.add(o)
        if self.sessions is not None:
            self.sessions.add(o)

    def _is_old(self, observed_at: datetime) -> bool:
        return self.clock() - observed_at > LATE_AFTER

    def _late(self, observed_at: datetime, role: str | None) -> bool:
        """Is the record old, and so its sensor behind? Only for records stamped when they are
        written, never when a request begins."""
        late = self._is_old(observed_at)
        if late and role is not None:  # only a real sensor can say that it is behind
            self.stats.inc(f"late:{role}")
            self._behind_at = time.monotonic()
        return late

    def degraded(self) -> bool:
        """Evidence is degraded if lines were dropped in the last 60 s, the WAF sensor
        has gone silent while sources are still being tracked, a sensor is stale or still
        sending old records (its current ones are missing), or the trusted models failed to
        load."""
        counts = self.stats.snapshot()["counts"]
        assert isinstance(counts, dict)
        drops = int(counts.get("queue_drop", 0)) + int(counts.get("join_overflow", 0))
        now = time.monotonic()
        self._drop_samples.append((now, drops))
        while self._drop_samples and now - self._drop_samples[0][0] > 60:
            self._drop_samples.popleft()
        recent_drop = drops > self._drop_samples[0][1]
        waf_age = self.stats.age("waf")
        silent = waf_age is not None and waf_age > 120 and self.windows.tracked_sources > 0
        return (
            recent_drop
            or silent
            or (self._behind_at is not None and now - self._behind_at < CATCHING_UP_S)
            or self.model_error is not None
            or any(h["stale"] for h in self.sensor_health().values())
        )

    def sensor_health(self) -> dict[str, dict[str, object]]:
        """Heartbeat liveness of each mTLS sensor role, once the receiver is running.
        A sensor that never (re)connected since start is stale too: after a restart,
        a stuck sender is otherwise indistinguishable from an idle one (M5 finding)."""
        if self._started_at is None:
            return {}
        uptime = time.monotonic() - self._started_at
        out: dict[str, dict[str, object]] = {}
        # FW01 (role "ids") heartbeats from its watchdog only while Suricata runs, so a
        # stale "ids" entry means a dead IDS or a dead feed, not merely no alerts.
        for role in sorted(set(self.cfg.telemetry.tls_identities.values())):
            age = self.stats.age(f"heartbeat:{role}")
            stale = (age is None and uptime > HEARTBEAT_STALE_S) or (
                age is not None and age > HEARTBEAT_STALE_S
            )
            out[role] = {"heartbeat_age_s": None if age is None else round(age, 1), "stale": stale}
        return out

    # ------------------------------------------------------------- processing
    def tick(self, now: datetime | None = None) -> list[RiskAssessment]:
        """One processing step; deterministic given the ingested input."""
        t0 = time.perf_counter()
        now = now or self.clock()
        obs = self.correlator.flush()
        if self.last_tick is not None and now < self.last_tick - CLOCK_STEP:
            self._clock_set_back(self.last_tick, now)
        protected = [p.network for p in self.cfg.safety.protected]
        for e in self._flush_net():
            if any(e.client_ip in n for n in protected):
                # stored as evidence, but never assessed: a protected (management)
                # source can never be acted on, and its admin traffic is not behaviour
                self.stats.inc("net_protected_source")
                continue
            self.net_windows.add(e)
        for v in self.net_windows.emit(now):
            verdict = self.net_detector.assess(v)
            self.net_verdicts.append(verdict)
            if verdict.unfamiliar:
                self.stats.inc("net_strong" if verdict.strong else "net_unfamiliar")
        sensors = set(self.cfg.telemetry.waf_sensor_ips)
        if sensors and obs:
            own = [o for o in obs if o.client_ip in sensors]
            if own:  # helper self-tests, not client behaviour
                self.stats.inc("sensor_self", len(own))
                obs = [o for o in obs if o.client_ip not in sensors]
        if obs:
            # Only observations the store accepted (request_id is UNIQUE): a
            # replayed request id must not be windowed twice.
            accepted = self.events.add_observations(obs)
            if len(accepted) < len(obs):
                self.stats.inc("duplicate_request_id", len(obs) - len(accepted))
            for o in accepted:
                self._accept(o)
        for o in self.correlator.completed():
            self.stats.inc("completed_late")
            self.auth.add_late(o, now)
        out: list[RiskAssessment] = []
        if (
            self.last_tick is None
            or (now - self.last_tick).total_seconds() >= self.cfg.window.hop_s
        ):
            self.last_tick = now
            vectors = self.windows.emit(now)
            degraded = self.degraded()
            findings = self._judge_sessions(now)
            for fv in vectors:
                finding = findings.get(fv.source_ip)
                out.append(self._process_window(fv, now, degraded, finding))
            self._record_timeline(now, vectors, out)
            http_sources = {fv.source_ip for fv in vectors}
            out += self._ids_only(now, http_sources, degraded)
            out += self._auth_only(now, http_sources, degraded)
            self.auth.prune(now)
            if self.lifecycle is not None and self.lifecycle.check(self.app_id, now):
                self.reload()  # probation breached: the parent champion is active again
            self.last_tick_mono = time.monotonic()  # only here: a round that failed does not count
        self.tick_ms.append((time.perf_counter() - t0) * 1000)
        return out

    def _clock_set_back(self, before: datetime, now: datetime) -> None:
        """Time sync after boot, or a restored snapshot: start the windows again rather than wait,
        blind, until the old time is reached."""
        log.warning("clock_set_back", seconds=(before - now).total_seconds())
        self.stats.inc("clock_set_back")
        self.last_tick = None
        self.windows.clear()
        self.net_windows.clear()
        self._ids_only_at.clear()
        self.correlation.clock_set_back(now)
        if self.sessions is not None:
            self.sessions = SessionTracker(self.sessions.model)

    def _judge_sessions(self, now: datetime) -> dict[IPv4Address, SessionFinding]:
        """A fault in this optional detector must never cost the other detectors a tick."""
        if self.sessions is None:
            return {}
        try:
            found = self.sessions.judge(now)
            for ip, f in found.items():
                self._remember_session(ip, f, now)
            # switched off: shown to the operator, and no decision or stored record changes
            return found if self.cfg.safety.session_rate_limit else {}
        except Exception as exc:
            self.sessions = None
            self.session_error = f"switched off after a fault: {exc}"
            log.exception("session_detector_failed")
            return {}

    def _remember_session(self, ip: IPv4Address, f: SessionFinding, now: datetime) -> None:
        seen = self.session_sightings.pop(ip, None)
        if seen is None or now - seen.last_seen > SIGHTING_GAP:
            seen = SessionSighting(ip, now, now, f)
            log.info("session_unlike_users", source=str(ip), score=f.score, drivers=f.drivers)
        strongest = f if f.score > seen.strongest.score else seen.strongest
        self.session_sightings[ip] = SessionSighting(ip, seen.first_seen, now, strongest)
        while len(self.session_sightings) > MAX_SIGHTINGS:
            del self.session_sightings[next(iter(self.session_sightings))]  # least recently seen

    def _process_window(
        self,
        fv: FeatureVector,
        now: datetime,
        degraded: bool,
        finding: SessionFinding | None = None,
    ) -> RiskAssessment:
        detections = self.inference.score(fv)
        ra = self.correlation.assess(fv, detections, now, degraded=degraded, session=finding)
        if self.lifecycle is not None:
            self.lifecycle.observe(fv.app_id, detections)  # probation counts only
        watched = self.policies.has_active(fv.source_ip, {PolicyKind.WATCH})
        self.analysis.add_features([fv], dataset_id=None)
        for d in detections:
            if d.is_anomalous or watched:
                self.analysis.add_detection(d)
        if ra.score > 0 or watched:
            self.analysis.add_assessment(ra)
        self.live[fv.source_ip] = LiveSource(
            source_ip=fv.source_ip,
            app_id=fv.app_id,
            last_seen=now,
            risk=ra,
            features=fv,
            detections=detections,
        )
        negative = {e.category for e in ra.evidence if e.points > 0} & {
            EvidenceCategory.WAF,
            EvidenceCategory.IDS,
            EvidenceCategory.AUTH,
        }
        if negative:
            self.reputation.taint(fv.source_ip, now, "+".join(sorted(map(str, negative))))
        if self.drift is not None:
            routes = {o for o in self._routes_of(fv)}
            self.drift.observe(fv, ra, routes, self.reputation.is_tainted(fv.source_ip, now))
        self._decide(ra, now, degraded)
        if self.shadow is not None:
            self.shadow.submit(fv, ra)  # shadow only: never influences the decision above
        return ra

    def _ids_only(
        self, now: datetime, http_sources: set[IPv4Address], degraded: bool
    ) -> list[RiskAssessment]:
        """IDS-only view (M5): sources the IDS reports but with no HTTP window now."""
        out = []
        stale = [s for s, at in self._ids_only_at.items() if now - at > 10 * IDS_ONLY_EVERY]
        for s in stale:
            del self._ids_only_at[s]
        protected = [p.network for p in self.cfg.safety.protected]
        for src in self.correlation.ids_sources(now) - http_sources:
            last = self._ids_only_at.get(src)
            if (last and now - last < IDS_ONLY_EVERY) or any(src in n for n in protected):
                continue
            ra = self.correlation.assess_ids_only(self.app_id, src, now)
            if ra is None:
                continue
            self._ids_only_at[src] = now
            self.stats.inc("ids_only_assessment")
            if ra.score > 0:
                self.analysis.add_assessment(ra)
            self._decide(ra, now, degraded)
            out.append(ra)
        return out

    def _auth_only(
        self, now: datetime, http_sources: set[IPv4Address], degraded: bool
    ) -> list[RiskAssessment]:
        """AUTH-only view (A3): login activity from a source with no HTTP window now
        (a slow guesser sends too few requests for one)."""
        out = []
        protected = [p.network for p in self.cfg.safety.protected]
        for src in self.auth.active_sources(now) - http_sources:
            if any(src in n for n in protected):
                continue
            ra = self.correlation.assess_auth_only(self.app_id, src, now)
            if ra is None:
                continue
            self.stats.inc("auth_only_assessment")
            self.analysis.add_assessment(ra)
            self._decide(ra, now, degraded)
            out.append(ra)
        return out

    def _routes_of(self, fv: FeatureVector) -> set[str]:
        recent = self.events.recent_observations(limit=60, source_ip=fv.source_ip)
        return {o.route for o in recent if o.observed_at >= fv.window_start}

    def _decide(self, ra: RiskAssessment, now: datetime, degraded: bool) -> None:
        if self.inference.strategy is Strategy.STATIC:
            return
        # account-aware login evidence acts below the score bands (A3 §2.2)
        if ra.band is RiskBand.NONE and EvidenceCategory.AUTH not in ra.corroborating_categories:
            return
        if self.policies.has_active(ra.source_ip, {PolicyKind.SOURCE_BLOCK}):
            return  # already maximally contained for this service
        prior = self.correlation.prior_enforcements(ra.source_ip, timedelta(hours=6), now)
        accounts = 0
        # Only these can be held back because the address is shared: a block, a login deny, and a
        # limit that rests on the session alone.
        if (
            ra.score >= self.cfg.risk.block
            or EvidenceCategory.AUTH in ra.corroborating_categories
            or any(e.category is EvidenceCategory.SESSION and e.points > 0 for e in ra.evidence)
        ):
            window = timedelta(seconds=self.cfg.safety.shared_address_window_s)
            accounts = self.events.accounts_behind(ra.source_ip, now - window, now)
        active, since, repeats = self.policies.login_controls_of(ra.source_ip, now)
        login = LoginContext(
            active=active,
            failures_since=self.auth.failures_since(ra.source_ip, since, now) if since else 0,
            recent_repeats=repeats,
        )
        intent = self.decisions.decide(ra, prior, now, accounts, login)
        if intent is None:
            return
        if intent.kind not in (
            PolicyKind.SOURCE_BLOCK,
            PolicyKind.LOGIN_CONTROL,  # the ladder itself decides about active controls
        ) and self.policies.has_active(ra.source_ip, {intent.kind}):
            return
        # Suspicion that rests on the behaviour models alone must not stop those same models from
        # learning that the source is legitimate (a false positive on a new user would otherwise
        # make itself permanent). Corroborated suspicion, and any policy that really changes the
        # source's traffic (shadow learner), still taints.
        if intent.kind is not PolicyKind.WATCH and _NON_BEHAVIOUR & set(
            ra.corroborating_categories
        ):
            self.reputation.taint(ra.source_ip, now, f"policy:{intent.kind.value}")
        self.policies.submit(intent, degraded=degraded or not self.policies.ready_for(intent.kind))

    def _on_enforced(self, p: Policy) -> None:
        if p.kind is PolicyKind.SOURCE_BLOCK and isinstance(p.intent.target, SourceTarget):
            self.correlation.note_enforcement(
                p.intent.target.source_ip, p.effective_at or self.clock()
            )

    def _record_timeline(
        self, now: datetime, vectors: list[FeatureVector], ras: list[RiskAssessment]
    ) -> None:
        self.timeline.append(
            {
                "t": now.isoformat(),
                "sources": len(vectors),
                "requests": sum(v.n_requests for v in vectors),
                "max_risk": max((r.score for r in ras), default=0.0),
                "anomalous": sum(
                    1
                    for r in ras
                    if any(e.category is EvidenceCategory.BEHAVIOR_ML for e in r.evidence)
                ),
            }
        )

    def check_drift(self, now: datetime | None = None) -> None:
        if self.drift is None:
            return
        report = self.drift.check(self.app_id, now or self.clock())
        if report is not None:
            self.adaptation_repo.add_drift(report)
            log.info("drift_report", signals=report.signals, assessment=report.assessment)

    # --------------------------------------------------------------- threads
    def start(self, lines: queue.Queue[Line] | None) -> None:
        self.lines = lines
        if lines is not None:  # a live receiver: mTLS sensors must heartbeat
            self._started_at = time.monotonic()
        self._spawn("processor", self._process_loop, 1.0, self._next_round)
        self.policies.background = True
        self._spawn("reconciler", self.policies.reconcile, 5.0, self.policies.wake)
        self._spawn("drift", self.check_drift, 30.0)
        self._spawn("retention", self._retention, 3600.0)
        if self.shadow is not None:
            self.shadow.start()

    def _spawn(
        self, name: str, fn: Callable[[], object], every: float, wake: threading.Event | None = None
    ) -> None:
        """Run ``fn`` every so many seconds, or as soon as ``wake`` is set."""
        pause = wake or self._stop

        def loop() -> None:
            while not self._stop.is_set():
                if wake is not None:
                    wake.clear()  # before the work: a request made during it starts another round
                try:
                    fn()
                except Exception:
                    log.exception("loop_error", loop=name)
                pause.wait(every)

        th = threading.Thread(target=loop, name=name, daemon=True)
        th.start()
        self._threads.append(th)

    def _process_loop(self) -> None:
        """Take the waiting lines, then assess. While a backlog comes in, wait for the sender, which
        sends in bursts, and start the next round at once instead of after the usual pause."""
        if self.lines is not None:
            until = time.monotonic() + DRAIN_S
            taken, many = 0, max(1, self.cfg.telemetry.queue_size // 2)
            while (left := until - time.monotonic()) > 0:
                wait = min(left, REFILL_S) if self._backlog or taken >= many else 0.0
                try:
                    sender, line, role = self.lines.get(block=wait > 0, timeout=wait or None)
                except queue.Empty:
                    break
                taken += 1
                self.ingest_line(sender, line, role)
            self._backlog = taken >= many
        self.tick()
        if self._backlog:
            self._next_round.set()

    def _retention(self) -> None:
        now = self.clock()
        self.events.purge_before(now - WATCH_RETENTION)
        n = self.analysis.purge_assessments_before(now - self.assessment_retention)
        if n:
            log.info("assessments_purged", count=n)
        self.policies.repo.purge_rejected_before(now - self.assessment_retention)
        self.analysis.reclaim_space()

    def stop(self) -> None:
        self._stop.set()
        self._next_round.set()
        self.policies.wake.set()
        if self.shadow is not None:
            self.shadow.stop()
