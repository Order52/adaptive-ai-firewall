"""Evidence correlation → explainable risk assessment.

Each evidence category contributes bounded points with a recorded reason. The
total is an *evidence score* (0..100), not a probability. Behavioral detectors
(statistical and ML) share one corroboration category because they read the
same features; HISTORY is context and never counts as corroboration.
"""

from __future__ import annotations

import math
from collections import defaultdict, deque
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from ipaddress import IPv4Address

from afw.config import RiskConfig
from afw.correlation.auth import AuthTracker
from afw.domain.common import new_id
from afw.domain.detection import DetectionResult, DetectorKind
from afw.domain.events import IdsAlert
from afw.domain.features import FeatureVector
from afw.domain.risk import (
    EvidenceCategory,
    EvidenceItem,
    RiskAssessment,
    RiskBand,
    independence_key,
)
from afw.ml.session import SESSION_FEATURES, SessionFinding

MAX_IDS_SOURCES = 2000
CAPS = {
    EvidenceCategory.BEHAVIOR_ML: 35.0,
    EvidenceCategory.BEHAVIOR_STAT: 25.0,
    EvidenceCategory.AUTH: 30.0,
    EvidenceCategory.WAF: 30.0,
    EvidenceCategory.IDS: 25.0,
    EvidenceCategory.HISTORY: 15.0,
}
# SESSION has no cap because it is not added up: see ``_session``. All three describe behaviour,
# so together they are one corroborating category, never two.
_BEHAVIOR = {
    EvidenceCategory.BEHAVIOR_ML,
    EvidenceCategory.BEHAVIOR_STAT,
    EvidenceCategory.SESSION,
}


def _severity(det: DetectionResult, quantile_span: float) -> float:
    """0..1: how far past the threshold, relative to benign score spread."""
    return max(0.0, min(1.0, (det.score - det.threshold) / max(quantile_span, 1e-9)))


@dataclass
class _History:
    enforced: deque[datetime] = field(default_factory=lambda: deque(maxlen=20))
    high_risk: deque[datetime] = field(default_factory=lambda: deque(maxlen=50))


class CorrelationEngine:
    def __init__(
        self, risk: RiskConfig, ids_lookback_s: int = 60, auth: AuthTracker | None = None
    ) -> None:
        """``auth``: account-aware AUTH evidence (A3). Without it the A2 window rule is
        used; that is kept only as the baseline for comparisons and for callers that
        have no observation stream."""
        self.cfg = risk
        self.auth = auth
        self.ids_lookback = timedelta(seconds=ids_lookback_s)
        self._ids: dict[IPv4Address, deque[IdsAlert]] = defaultdict(lambda: deque(maxlen=200))
        self._history: dict[IPv4Address, _History] = defaultdict(_History)
        self.spans: dict[DetectorKind, float] = {}

    # -- inputs ---------------------------------------------------------------
    def add_ids(self, alert: IdsAlert) -> None:
        if alert.src_ip not in self._ids and len(self._ids) >= MAX_IDS_SOURCES:
            del self._ids[min(self._ids, key=lambda s: self._ids[s][-1].observed_at)]
        self._ids[alert.src_ip].append(alert)

    def note_enforcement(self, source: IPv4Address, at: datetime) -> None:
        self._history[source].enforced.append(at)

    def set_score_span(self, kind: DetectorKind, quantiles: Sequence[float]) -> None:
        if len(quantiles) >= 100:
            self.spans[kind] = max(quantiles[99] - quantiles[50], 1e-6)

    # -- assessment -----------------------------------------------------------
    def assess(
        self,
        fv: FeatureVector,
        detections: Sequence[DetectionResult],
        now: datetime,
        degraded: bool = False,
        session: SessionFinding | None = None,
    ) -> RiskAssessment:
        items: list[EvidenceItem] = []
        items += self._behavior(detections)
        items += self._auth(fv)
        items += self._waf(fv)
        items += self._ids_evidence(fv.source_ip, fv.window_end)
        items += self._history_evidence(fv.source_ip, now)

        totals: dict[EvidenceCategory, float] = defaultdict(float)
        for it in items:
            totals[it.category] += it.points
        score = min(100.0, sum(min(v, CAPS[k]) for k, v in totals.items()))
        if session is not None:
            item = self._session(session, score)
            items.append(item)
            totals[item.category] = item.points
            score += item.points
        cats = {k for k, v in totals.items() if v > 0 and k is not EvidenceCategory.HISTORY}
        others = cats - _BEHAVIOR
        # ADR-027: behaviour counts only if it is anomalous for reasons other than
        # the events that already produced the AUTH/WAF evidence.
        key = independence_key(others)
        behavior_independent = not key or any(
            d.is_anomalous and key in d.independent_of for d in detections
        )
        discounted: tuple[EvidenceCategory, ...] = ()
        if cats & _BEHAVIOR and not behavior_independent:
            discounted = (EvidenceCategory.BEHAVIOR_ML,)
        corroborating = sorted(
            ({EvidenceCategory.BEHAVIOR_ML} if cats & _BEHAVIOR and not discounted else set())
            | others,
            key=str,
        )
        band = self._band(score)
        if band in (RiskBand.HIGH, RiskBand.CRITICAL):
            self._history[fv.source_ip].high_risk.append(now)
        ml = next((d for d in detections if d.detector is DetectorKind.ISOLATION_FOREST), None)
        any_det = ml or (detections[0] if detections else None)
        return RiskAssessment(
            assessment_id=new_id("risk"),
            app_id=fv.app_id,
            source_ip=fv.source_ip,
            assessed_at=now,
            window_end=fv.window_end,
            score=round(score, 1),
            band=band,
            evidence=tuple(items),
            corroborating_categories=tuple(corroborating),
            model_version=ml.model_version if ml else None,
            profile_version=any_det.profile_version if any_det else None,
            detection_ids=tuple(d.detection_id for d in detections),
            detections=tuple(detections),
            degraded_telemetry=degraded,
            discounted_categories=discounted,
        )

    def ids_sources(self, now: datetime) -> set[IPv4Address]:
        """Sources with IDS alerts inside the lookback."""
        lo = now - self.ids_lookback
        return {src for src, q in self._ids.items() if q and q[-1].observed_at >= lo}

    def assess_ids_only(
        self, app_id: str, src: IPv4Address, now: datetime
    ) -> RiskAssessment | None:
        """Assessment for a source seen only by the IDS (scans, non-HTTP probing)."""
        items = self._ids_evidence(src, now)
        if not items:
            return None
        items += self._history_evidence(src, now)
        totals: dict[EvidenceCategory, float] = defaultdict(float)
        for it in items:
            totals[it.category] += it.points
        score = min(100.0, sum(min(v, CAPS[k]) for k, v in totals.items()))
        return RiskAssessment(
            assessment_id=new_id("risk"),
            app_id=app_id,
            source_ip=src,
            assessed_at=now,
            window_end=now,
            score=round(score, 1),
            band=self._band(score),
            evidence=tuple(items),
            corroborating_categories=(EvidenceCategory.IDS,),
            model_version=None,
            profile_version=None,
            view="ids_only",
        )

    def assess_auth_only(
        self, app_id: str, src: IPv4Address, now: datetime
    ) -> RiskAssessment | None:
        """Assessment for a source with login activity but no HTTP window (A3): a slow
        guesser sends fewer requests than a window needs and was never assessed."""
        if self.auth is None:
            return None
        items = self.auth.evidence(src, now)
        if not items:
            return None
        items += self._history_evidence(src, now)
        totals: dict[EvidenceCategory, float] = defaultdict(float)
        for it in items:
            totals[it.category] += it.points
        score = min(100.0, sum(min(v, CAPS[k]) for k, v in totals.items()))
        return RiskAssessment(
            assessment_id=new_id("risk"),
            app_id=app_id,
            source_ip=src,
            assessed_at=now,
            window_end=now,
            score=round(score, 1),
            band=self._band(score),
            evidence=tuple(items),
            corroborating_categories=(EvidenceCategory.AUTH,),
            model_version=None,
            profile_version=None,
            view="auth_only",
        )

    def _band(self, score: float) -> RiskBand:
        c = self.cfg
        if score >= c.escalate:
            return RiskBand.CRITICAL
        if score >= c.block:
            return RiskBand.HIGH
        if score >= c.rate_limit:
            return RiskBand.ELEVATED
        if score >= c.watch:
            return RiskBand.LOW
        return RiskBand.NONE

    def _behavior(self, detections: Sequence[DetectionResult]) -> list[EvidenceItem]:
        out = []
        for d in detections:
            if not d.is_anomalous:
                continue
            sev = _severity(d, self.spans.get(d.detector, 1.0))
            ml = d.detector is not DetectorKind.ROBUST_STATS
            base, extra = (20.0, 15.0) if ml else (15.0, 10.0)
            top = ", ".join(
                f"{c.feature}={c.value:g} (profile median {c.baseline_median:g}, z={c.robust_z:g})"
                for c in d.contributions[:3]
            )
            out.append(
                EvidenceItem(
                    category=EvidenceCategory.BEHAVIOR_ML if ml else EvidenceCategory.BEHAVIOR_STAT,
                    code=f"{d.detector.value}_anomaly",
                    points=round(base + extra * sev, 1),
                    detail=(
                        f"{d.detector.value} score {d.score:.3f} ≥ threshold {d.threshold:.3f} "
                        f"(benign pct {d.benign_percentile:.0f}); top drivers: {top or 'n/a'}"
                    ),
                    observed={
                        "score": d.score,
                        "threshold": d.threshold,
                        "severity": round(sev, 3),
                    },
                    refs=(d.detection_id,),
                )
            )
        return out

    def _session(self, s: SessionFinding, score: float) -> EvidenceItem:
        """ADR-056. Lifts the score *to* the rate-limit line and never past it: a session unlike
        any user's justifies slowing a source down, and says nothing more as it gets odder. One
        that rests on refused requests or failed logins adds nothing: others judge those."""
        why = "; ".join(f"{SESSION_FEATURES[f]} ({z:.1f}x)" for f, z in s.drivers)
        return EvidenceItem(
            category=EvidenceCategory.SESSION,
            code="session_unlike_users",
            points=round(max(0.0, self.cfg.rate_limit - score), 1) if s.independent else 0.0,
            detail=f"session score {s.score:g}, the line is at {s.threshold:g}: {why}",
            observed={"score": s.score, "threshold": s.threshold}
            | {f: round(z, 1) for f, z in s.drivers},
        )

    def _auth(self, fv: FeatureVector) -> list[EvidenceItem]:
        if self.auth is not None:
            return self.auth.evidence(fv.source_ip, fv.window_end)
        return self._auth_window_a2(fv)

    def _auth_window_a2(self, fv: FeatureVector) -> list[EvidenceItem]:
        """The A2 rule: >= 5 failures at >= 50 % inside one window (baseline only)."""
        fails = fv.evidence.get("auth_failures", 0.0)
        attempts = fv.evidence.get("login_attempts", 0.0)
        users = fv.values.get("distinct_usernames", 0.0)
        if fails < 5 or attempts == 0 or fails / attempts < 0.5:
            return []
        points = 15.0 + min(10.0, fails - 5) + (5.0 if users >= 3 else 0.0)
        return [
            EvidenceItem(
                category=EvidenceCategory.AUTH,
                code="repeated_auth_failure" if users < 3 else "credential_spraying",
                points=points,
                detail=(
                    f"{int(fails)}/{int(attempts)} login attempts failed in "
                    f"{(fv.window_end - fv.window_start).seconds}s across {int(users)} usernames"
                ),
                observed={"failures": fails, "attempts": attempts, "usernames": users},
                refs=fv.request_ids[-10:],
            )
        ]

    def _waf(self, fv: FeatureVector) -> list[EvidenceItem]:
        blocked = fv.evidence.get("waf_blocked", 0.0)
        hits = fv.evidence.get("waf_signal_requests", 0.0)
        if hits == 0:
            return []
        families = {k: v for k, v in fv.evidence.items() if k.startswith("crs_") and v > 0}
        points = 10.0 + 5.0 * min(blocked, 4) + (5.0 if len(families) >= 2 else 0.0)
        return [
            EvidenceItem(
                category=EvidenceCategory.WAF,
                code="crs_blocked" if blocked else "crs_matched",
                points=points,
                detail=(
                    f"OWASP CRS flagged {int(hits)} request(s) (score>=5 or blocked), "
                    f"blocked {int(blocked)}; "
                    f"families: {', '.join(sorted(families)) or 'generic'}; "
                    f"max anomaly {int(fv.evidence.get('waf_max_anomaly', 0))}"
                ),
                observed={k: float(v) for k, v in families.items()} | {"blocked": blocked},
                refs=fv.request_ids[-10:],
            )
        ]

    def _ids_evidence(self, src: IPv4Address, at: datetime) -> list[EvidenceItem]:
        recent = [
            a for a in self._ids.get(src, ()) if at - self.ids_lookback <= a.observed_at <= at
        ]
        if not recent:
            return []
        worst = min(a.severity for a in recent)
        points = {1: 20.0, 2: 12.0, 3: 6.0}.get(worst, 3.0) + min(5.0, len(recent) - 1)
        sigs = sorted({a.signature for a in recent})[:3]
        return [
            EvidenceItem(
                category=EvidenceCategory.IDS,
                code="suricata_alert",
                points=points,
                detail=(
                    f"{len(recent)} Suricata alert(s), worst severity {worst}: {'; '.join(sigs)}"
                ),
                observed={"alerts": len(recent), "worst_severity": worst},
                refs=tuple(a.event_id for a in recent[-5:]),
            )
        ]

    def _history_evidence(self, src: IPv4Address, now: datetime) -> list[EvidenceItem]:
        h = self._history.get(src)
        if h is None:
            return []
        hl = self.cfg.history_half_life_s

        def fading(times: deque[datetime]) -> float:
            # never negative: after the clock was set back a time may still lie ahead
            ages = (max(0.0, (now - t).total_seconds()) for t in times)
            return sum(math.exp(-math.log(2) * age / hl) for age in ages)

        decay = fading(h.enforced) * 10.0 + fading(h.high_risk)
        if decay < 1.0:
            return []
        return [
            EvidenceItem(
                category=EvidenceCategory.HISTORY,
                code="prior_activity",
                points=round(min(15.0, decay), 1),
                detail=(
                    f"{len(h.enforced)} prior enforcement(s), {len(h.high_risk)} prior high-risk "
                    f"window(s); decayed with {int(hl)}s half-life"
                ),
                observed={"enforcements": len(h.enforced), "high_risk_windows": len(h.high_risk)},
            )
        ]

    def clock_set_back(self, now: datetime) -> None:
        """What happened "in the future" counts as just now, so that it goes on fading."""
        for h in self._history.values():
            for q in (h.enforced, h.high_risk):
                past = [min(t, now) for t in q]
                q.clear()
                q.extend(past)

    def prior_enforcements(self, src: IPv4Address, within: timedelta, now: datetime) -> int:
        h = self._history.get(src)
        return 0 if h is None else sum(1 for t in h.enforced if now - t <= within)
