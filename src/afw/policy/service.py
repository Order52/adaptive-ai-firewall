"""Policy lifecycle orchestration and desired-vs-actual reconciliation.

``_cycle`` lets one reconciliation at a time talk to devices and probes. ``_lock`` serializes the
writers and is never held during that, so a slow device cannot hold up detection: a cycle writes a
policy only if nobody changed it meanwhile, and otherwise leaves it for the next cycle. Lock order:
``_cycle``, then ``_lock``. Every state change is journaled in the
policy history and the audit log. Enforcement is level-triggered: each cycle
computes the full desired state from all non-expired owning policies and asks
each backend to converge, then verifies by read-back (and traffic probes where
available) before claiming ENFORCED.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from ipaddress import IPv4Address

import structlog

from afw.domain.common import new_id, stable_hash, utcnow
from afw.domain.policy import (
    TERMINAL_STATES,
    ContractTarget,
    CountryTarget,
    OperatingMode,
    Policy,
    PolicyIntent,
    PolicyKind,
    PolicyOrigin,
    PolicyState,
    RateProfile,
    SourceTarget,
)
from afw.policy.geo import DIRECTIONS, Direction, GeoTables
from afw.policy.validator import ACTIVE_LIMIT, PolicyValidator, Verdict
from afw.ports.enforcement import (
    ApplyReport,
    DesiredState,
    EnforcementBackend,
    ObservedState,
    TrafficProbe,
)
from afw.ports.repositories import AuditLog, PolicyRepository, SettingsRepository

log = structlog.get_logger(__name__)
S = PolicyState

OWNING_STATES = frozenset({S.APPLYING, S.APPLIED_UNVERIFIED, S.ENFORCED, S.UNKNOWN})
# States in which a policy is (or may still be) changing the source's traffic. A proposal that is
# only validated or awaiting approval (monitor mode, approval mode) has not touched anything.
AFFECTING_STATES = OWNING_STATES | frozenset({S.EXPIRING, S.ROLLBACK_PENDING})
DEVICE_STATES = AFFECTING_STATES | frozenset({S.FAILED})
TRACKED_STATES = OWNING_STATES | frozenset(
    {S.VALIDATED, S.PENDING_APPROVAL, S.EXPIRING, S.ROLLBACK_PENDING, S.FAILED}
)
MAX_APPLY_ATTEMPTS = 3
GEO_PROBE_INTERVAL = timedelta(seconds=30)
REFUSAL_HOLDS = timedelta(minutes=15)  # a person's no outlasts the AI's next decisions
REFUSED_STATES = frozenset({S.REJECTED, S.ROLLBACK_PENDING, S.ROLLED_BACK})
PROBE_BUDGET_S = 15.0  # per cycle; silent probe agents must not keep a cycle from ending
REJECTION_REPEAT = timedelta(minutes=10)  # the same refusal is recorded once in this time
INTERIM = "interim_until_approved"


def idempotency_key(intent: PolicyIntent) -> str:
    return stable_hash(
        {
            "kind": intent.kind,
            "app": intent.app_id,
            "service": intent.service,
            "target": intent.target.model_dump(mode="json"),
            "level": intent.escalation_level,
            "rate": intent.rate_profile,
        }
    )[:32]


def _what(intent: PolicyIntent) -> tuple[str, PolicyKind, str]:
    """What a refusal is about: this kind of restriction on this target of this application."""
    return intent.app_id, intent.kind, intent.target.model_dump_json()


class PolicyError(ValueError):
    pass


class _ChangedMeanwhile(Exception):
    """Someone else moved this policy on while the devices were being contacted."""


@dataclass
class ReconcileReport:
    at: datetime
    reports: list[ApplyReport] = field(default_factory=list)
    observed: list[ObservedState] = field(default_factory=list)
    transitions: list[tuple[str, str, str]] = field(default_factory=list)
    heartbeat: bool = False


class PolicyService:
    def __init__(
        self,
        repo: PolicyRepository,
        validator: PolicyValidator,
        backends: Iterable[EnforcementBackend],
        settings: SettingsRepository,
        audit: AuditLog,
        probe: TrafficProbe | None = None,
        clock: Callable[[], datetime] = utcnow,
        on_enforced: Callable[[Policy], None] | None = None,
        geo: GeoTables | None = None,
    ) -> None:
        self.repo = repo
        self.validator = validator
        self.backends = list(backends)
        self.settings = settings
        self.audit = audit
        self.probe = probe
        self.clock = clock
        self.on_enforced = on_enforced
        self.geo = geo
        self._geo_probed: dict[str, datetime] = {}
        self._lock = threading.RLock()
        self._cycle = threading.RLock()
        # Set while a reconciler thread is running: AI policies are then applied by it, at once,
        # and not on the thread that analyses traffic.
        self.background = False
        self.wake = threading.Event()
        self._reconciled: set[str] = set()  # backends reached since start
        self._deadline: dict[str, float] = {}  # monotonic end of each timed policy
        self._probed: dict[str, float] = {}  # when each policy's traffic was last probed
        self._probe_s = 0.0  # spent on probes in this cycle
        self._service_silent = False  # the control probe did not answer in this cycle
        # When a person last refused this restriction (monotonic); None: they asked for it since.
        self._refused: dict[tuple[str, PolicyKind, str], float | None] = {}
        self.bookkeeping_error: str | None = None
        self.last_cycle: float | None = None  # monotonic time of the last finished cycle
        self._attempts: dict[str, int] = {}
        self.last_report: ReconcileReport | None = None

    # ---------------------------------------------------------------- queries
    @property
    def reconciled_since_start(self) -> bool:
        return all(b.name in self._reconciled for b in self.backends)

    def ready_for(self, kind: PolicyKind) -> bool:
        """The device that would enforce this kind has been reconciled since the start. Another
        device being down is no reason to stop using this one."""
        b = self.backend_for(kind)
        return b is None or b.name in self._reconciled

    def _expired(self, p: Policy, now: datetime) -> bool:
        """Also true once the policy's duration has really passed, so that a clock set back cannot
        prolong a restriction."""
        if p.is_expired(now):
            return True
        if p.expires_at is None:
            return False
        left = (p.expires_at - now).total_seconds()
        if p.intent.duration_s is not None:
            left = min(left, p.intent.duration_s)
        mono = time.monotonic()
        return mono >= self._deadline.setdefault(p.policy_id, mono + left)

    def _proposals_hold(self) -> bool:
        """Outside auto mode a proposal waiting for a person stands in for the action. In auto mode
        it must not: the source is not restricted at all while it waits."""
        return self.settings.get_mode() is not OperatingMode.AUTO

    def backend_for(self, kind: PolicyKind) -> EnforcementBackend | None:
        return next((b for b in self.backends if kind in b.handles), None)

    def active(self) -> list[Policy]:
        return self.repo.in_states(OWNING_STATES)

    def _against(self, source: IPv4Address, kinds: set[PolicyKind], states: frozenset[S]) -> bool:
        return any(
            p.kind in kinds
            and isinstance(p.intent.target, SourceTarget)
            and p.intent.target.source_ip == source
            and not self._stale_record(p)
            for p in self.repo.in_states(states)
        )

    def _stale_record(self, p: Policy) -> bool:
        """An AI proposal only recorded in monitor mode, seen after leaving monitor mode. It
        was never applied, so it must not stand in the way of real enforcement."""
        return (
            p.state is S.VALIDATED
            and p.intent.origin is PolicyOrigin.AI
            and p.mode_at_creation is OperatingMode.MONITOR
            and self.settings.get_mode() is not OperatingMode.MONITOR
        )

    def _enforcing_count(self) -> int:
        """Policies that count against the active limit: WATCH entries change no traffic."""
        return sum(1 for p in self.active() if p.kind is not PolicyKind.WATCH)

    def has_active(self, source: IPv4Address, kinds: set[PolicyKind]) -> bool:
        """Enforced, or proposed where proposals count (not in auto mode); used to de-duplicate."""
        waiting = {S.PENDING_APPROVAL} if self._proposals_hold() else set()
        return self._against(source, kinds, OWNING_STATES | {S.VALIDATED} | waiting)

    def is_affecting(self, source: IPv4Address, kinds: set[PolicyKind]) -> bool:
        """A policy of these kinds is changing the source's traffic (not merely proposed)."""
        return self._against(source, kinds, AFFECTING_STATES)

    def login_controls_of(
        self, source: IPv4Address, now: datetime, within: timedelta = timedelta(hours=1)
    ) -> tuple[RateProfile | None, datetime | None, int]:
        """(profile in force or pending, when it started, login controls that were really applied
        to the source and ended within ``within``): the inputs of the A3 login ladder."""
        waiting = {S.PENDING_APPROVAL} if self._proposals_hold() else set()
        live = OWNING_STATES | {S.VALIDATED} | waiting
        active: RateProfile | None = None
        since: datetime | None = None
        for p in self.repo.in_states(live):
            t = p.intent.target
            if p.kind is not PolicyKind.LOGIN_CONTROL or not isinstance(t, SourceTarget):
                continue
            if t.source_ip != source or self._expired(p, now) or self._stale_record(p):
                continue
            if active is not RateProfile.LOGIN_DENY:
                active = p.intent.rate_profile
                since = p.effective_at or p.created_at
        ended = sum(
            1
            for p in self.repo.recent(500)
            if p.kind is PolicyKind.LOGIN_CONTROL
            and isinstance(p.intent.target, SourceTarget)
            and p.intent.target.source_ip == source
            and p.state in TERMINAL_STATES | {S.EXPIRING, S.SUPERSEDED}
            and any(h.to_state in (S.ENFORCED, S.APPLIED_UNVERIFIED) for h in p.history)
            and now - p.updated_at <= within
        )
        return active, since, ended

    # -------------------------------------------------------------- mutations
    def simulate(self, intent: PolicyIntent, degraded: bool = False) -> Verdict:
        mode = self.settings.get_mode()
        return self.validator.validate(
            intent, mode, self._enforcing_count(), self.clock(), degraded_telemetry=degraded
        )

    def check_approval(self, policy: Policy) -> Verdict:
        """The verdict ``approve`` would reach now."""
        return self.validator.validate(
            policy.intent, OperatingMode.ASSISTED, self._enforcing_count(), self.clock()
        )

    def unchanged(self, intent: PolicyIntent) -> Policy | None:
        """The restriction a person's request would leave exactly as it is, because the same one is
        already in force or just being removed: ``submit`` answers with that one."""
        key = idempotency_key(intent)
        owner = self._owner(key)
        if owner is not None:
            return None if self._outlasts(owner, intent, self.clock()) else owner
        last = self.repo.by_idempotency_key(key)
        ending = last is not None and last.state in (S.EXPIRING, S.ROLLBACK_PENDING)
        return last if last and ending and last.intent.origin is not PolicyOrigin.AI else None

    def _owner(self, key: str) -> Policy | None:
        return next(
            (p for p in self.repo.in_states(OWNING_STATES) if p.idempotency_key == key), None
        )

    @staticmethod
    def _outlasts(owner: Policy, intent: PolicyIntent, now: datetime) -> bool:
        """A person asking for longer than the AI's enforced action replaces it; anything else is
        already in force."""
        return (
            intent.origin in (PolicyOrigin.OPERATOR, PolicyOrigin.MCP)
            and owner.intent.origin is PolicyOrigin.AI
            and owner.state is S.ENFORCED
            and owner.expires_at is not None
            and intent.duration_s is not None
            and now + timedelta(seconds=intent.duration_s) > owner.expires_at
        )

    def submit(self, intent: PolicyIntent, degraded: bool = False) -> Policy:
        if intent.origin in (PolicyOrigin.OPERATOR, PolicyOrigin.MCP):
            self._settle()
            self._refused[_what(intent)] = None  # wanting it now overrides an earlier refusal
        policy = self._submit(intent, degraded)
        if policy.state is S.PENDING_APPROVAL:
            interim = self._interim(intent, degraded)
            if interim is not None:
                self._submit(interim, degraded)
        return policy

    def _interim(self, intent: PolicyIntent, degraded: bool) -> PolicyIntent | None:
        """A repeat offender's block is longer than the AI may apply alone, so it waits for a
        person. Until then: a block of the length the AI may apply, or the source that has earned
        the longest block would be the one that gets none. The validator judges it as usual."""
        longest = self.validator.cfg.safety.max_auto_duration_s
        if (
            intent.kind is not PolicyKind.SOURCE_BLOCK
            or intent.origin is not PolicyOrigin.AI
            or (intent.duration_s or 0) <= longest
        ):
            return None
        interim = intent.model_copy(
            update={
                "duration_s": longest,
                "escalation_level": 0,
                "reason_codes": (*intent.reason_codes, INTERIM),
            }
        )
        return interim if self._may_act(interim, self.simulate(interim, degraded)) else None

    def _may_act(self, intent: PolicyIntent, verdict: Verdict) -> bool:
        """The validator allows the AI to act alone, and no person has just refused or ended the
        same kind of restriction on this target. Until that wears off the AI can only propose it."""
        if not verdict.auto_eligible:
            return False
        key = _what(intent)
        if key in self._refused:  # a change of the clock does not matter here
            at = self._refused[key]
            return at is None or time.monotonic() - at >= REFUSAL_HOLDS.total_seconds()
        now = self.clock()
        return not any(  # from before a restart
            _what(p.intent) == key
            and any(
                h.to_state in (S.REJECTED, S.ROLLBACK_PENDING)
                and h.actor != "validator"
                and abs(now - h.at) < REFUSAL_HOLDS
                for h in p.history
            )
            for p in self.repo.in_states(REFUSED_STATES, since=now - REFUSAL_HOLDS)
        )

    def _waiting(self, intent: PolicyIntent) -> Policy | None:
        """The AI's own proposal of this kind for this target that waits for a person."""
        return next(
            (
                p
                for p in self.repo.in_states(frozenset({S.PENDING_APPROVAL}))
                if p.kind is intent.kind
                and p.intent.target == intent.target
                and p.intent.origin is PolicyOrigin.AI
            ),
            None,
        )

    def _submit(self, intent: PolicyIntent, degraded: bool) -> Policy:
        with self._lock:
            now = self.clock()
            key = idempotency_key(intent)
            owner = self._owner(key)
            human = intent.origin in (PolicyOrigin.OPERATOR, PolicyOrigin.MCP)
            supersede: Policy | None = None
            if owner is not None:
                if not self._outlasts(owner, intent, now):
                    return owner  # idempotent no-op
                supersede = owner
            existing = None if owner is not None else self.repo.by_idempotency_key(key)
            bridging = INTERIM in intent.reason_codes  # stands beside the proposal
            waiting = None if human or bridging or self._proposals_hold() else self._waiting(intent)
            if waiting is not None and owner is None:
                # Held back by a passing reason (ten actions this minute, degraded telemetry) that
                # may be gone: apply it now, or keep the one proposal.
                if not self._may_act(intent, self.simulate(intent, degraded)):
                    return waiting
                supersede = waiting
            elif (
                existing is not None
                and existing.state in TRACKED_STATES - {S.FAILED}
                and not self._stale_record(existing)
            ):
                human_over_proposal = (
                    human
                    and existing.intent.origin is PolicyOrigin.AI
                    and existing.state not in OWNING_STATES
                )
                # An AI proposal that was only recorded (monitor mode) or awaits approval owns
                # nothing on the device, so it must not swallow a person's explicit request.
                if not human_over_proposal:
                    return existing  # duplicate decision: idempotent no-op
                if existing.state in (S.VALIDATED, S.PENDING_APPROVAL):
                    supersede = existing  # closed below once the new request is accepted
            elif existing is not None and self._stale_record(existing):
                supersede = existing

            mode = self.settings.get_mode()
            verdict = self.validator.validate(
                intent, mode, self._enforcing_count(), now, degraded_telemetry=degraded
            )
            policy = Policy(
                policy_id=new_id("pol"),
                idempotency_key=key,
                intent=intent,
                state=S.PROPOSED,
                mode_at_creation=mode,
                created_at=now,
                updated_at=now,
                validation_notes=verdict.errors + verdict.notes,
            )
            actor = intent.requested_by
            if not verdict.ok:
                last = None if human else self.repo.by_idempotency_key(key)
                if (
                    last is not None
                    and last.state is S.REJECTED
                    and last.validation_notes == policy.validation_notes
                    and timedelta(0) <= now - last.updated_at < REJECTION_REPEAT
                ):
                    return last  # decided again every few seconds: one record is enough
                policy = policy.with_state(S.REJECTED, "validator", now, "; ".join(verdict.errors))
                self._save(policy, "rejected")
                return policy

            policy = policy.with_state(S.VALIDATED, "validator", now)
            if intent.kind is PolicyKind.WATCH:
                policy = self._start_apply(
                    policy, actor, now, "monitoring escalation (no traffic effect)"
                )
                # nothing to put on a device, so nothing to wait for
                policy = policy.with_state(S.APPLIED_UNVERIFIED, "controller", now)
                policy = policy.with_state(S.ENFORCED, "controller", now, "watchlist active")
                seen: dict[str, str | bool | float] = {"readback": True, "traffic": "n/a"}
                policy = policy.model_copy(update={"verification": seen})
            elif human:
                policy = policy.model_copy(update={"approved_by": actor})
                policy = self._start_apply(policy, actor, now, "operator-requested")
            elif mode is OperatingMode.MONITOR:
                policy = policy.activate(now)  # expiry clock for the record only
                self._save(policy, "recorded (monitor mode, not applied)")
                return policy
            elif self._may_act(intent, verdict):
                self.validator.record_auto(now)
                policy = self._start_apply(policy, "auto", now, "limited-automatic mode")
            else:
                policy = policy.with_state(S.PENDING_APPROVAL, "controller", now)
            self._save(policy, "submitted")
            if supersede is not None:
                # The person's request replaces the AI's pending proposal: close it, do not leave
                # it "pending" next to the policy that actually does the work.
                closed = supersede.with_state(
                    S.SUPERSEDED, actor, now, f"superseded by {policy.policy_id}"
                )
                self._save(closed, "superseded")
        if policy.state is S.APPLYING:
            if self.background and not human:
                self.wake.set()
                return policy
            self.reconcile()
            policy = self.repo.get(policy.policy_id) or policy
        return policy

    def approve(self, policy_id: str, actor: str) -> Policy:
        with self._lock:
            p = self._get(policy_id)
            if p.state is not S.PENDING_APPROVAL:
                raise PolicyError(f"policy is {p.state}, not pending approval")
            now = self.clock()
            verdict = self.check_approval(p)
            if verdict.errors and all(e.startswith(ACTIVE_LIMIT) for e in verdict.errors):
                # passes by itself: the proposal must survive it
                raise PolicyError(f"{verdict.errors[0]}; the proposal stays pending")
            if not verdict.ok:
                p = p.with_state(S.REJECTED, "validator", now, "; ".join(verdict.errors))
                self._save(p, "rejected at approval")
                return p
            p = p.model_copy(update={"approved_by": actor})
            p = self._start_apply(p, actor, now, "approved")
            self._save(p, "approved")
            self._refused[_what(p.intent)] = None
        self.reconcile()
        return self._get(policy_id)

    def reject(self, policy_id: str, actor: str, reason: str) -> Policy:
        self._settle()
        with self._lock:
            p = self._get(policy_id)
            p = p.with_state(S.REJECTED, actor, self.clock(), reason)
            self._save(p, "rejected by operator")
            self._refused[_what(p.intent)] = time.monotonic()
        self._end_bridge(p, actor)
        return p

    def _end_bridge(self, p: Policy, actor: str) -> None:
        """End the temporary block if ``p`` was a block of the same source. The refusal is already
        stored, so no new one can appear; one that is just being applied is ended after that."""
        for _ in range(4):
            with self._lock:
                bridges = [
                    q
                    for q in self.repo.in_states(OWNING_STATES | {S.FAILED})
                    if _what(q.intent) == _what(p.intent) and INTERIM in q.intent.reason_codes
                ]
                for q in bridges:
                    if q.state is not S.APPLYING:
                        q = q.with_state(S.ROLLBACK_PENDING, actor, self.clock(), "refused")
                        self._save(q, "rollback requested")
            if not bridges:
                return
            self.reconcile()

    def revoke(self, policy_id: str, actor: str, reason: str = "revoked") -> Policy:
        self._settle()
        with self._lock:
            p = self._get(policy_id)
            now = self.clock()
            if p.state in (S.VALIDATED, S.PENDING_APPROVAL):
                p = p.with_state(S.REJECTED, actor, now, reason)
                self._save(p, "withdrawn")
            else:
                p = p.with_state(S.ROLLBACK_PENDING, actor, now, reason)
                self._save(p, "rollback requested")
            self._refused[_what(p.intent)] = time.monotonic()
        self._end_bridge(p, actor)
        if p.state is S.ROLLBACK_PENDING:
            self.reconcile()
        return self._get(policy_id)

    def _settle(self) -> None:
        """A person's request must not meet a policy that is just being applied: that state can
        neither be revoked nor replaced."""
        if self.repo.in_states(frozenset({S.APPLYING})):
            self.reconcile()

    # --------------------------------------------------------- reconciliation
    def desired_state(self, now: datetime) -> DesiredState:
        blocked: set[IPv4Address] = set()
        denied: set[IPv4Address] = set()
        rates: dict[IPv4Address, RateProfile] = {}
        logins: dict[IPv4Address, RateProfile] = {}
        contracts: dict[str, ContractTarget] = {}
        geo: dict[Direction, set[str]] = {d: set() for d in DIRECTIONS}
        for p in self.repo.in_states(OWNING_STATES):
            if self._expired(p, now):
                continue
            t = p.intent.target
            if p.kind is PolicyKind.SOURCE_BLOCK and isinstance(t, SourceTarget):
                blocked.add(t.source_ip)
            elif p.kind is PolicyKind.WAF_DENY and isinstance(t, SourceTarget):
                denied.add(t.source_ip)
            elif p.kind is PolicyKind.RATE_LIMIT and isinstance(t, SourceTarget):
                prof = p.intent.rate_profile or RateProfile.MODERATE
                if rates.get(t.source_ip) is not RateProfile.STRICT:
                    rates[t.source_ip] = prof
            elif p.kind is PolicyKind.LOGIN_CONTROL and isinstance(t, SourceTarget):
                prof = p.intent.rate_profile or RateProfile.LOGIN_THROTTLE
                if logins.get(t.source_ip) is not RateProfile.LOGIN_DENY:
                    logins[t.source_ip] = prof
            elif p.kind is PolicyKind.GEO_BLOCK and isinstance(t, CountryTarget):
                if t.simulated:
                    blocked |= self.validator.geo_members(t)
                else:
                    for d in _directions(t):
                        geo[d].add(t.country_code)
            elif p.kind is PolicyKind.HTTP_CONTRACT and isinstance(t, ContractTarget):
                cur = contracts.get(t.route)
                if cur is None or t.revision > cur.revision:
                    contracts[t.route] = t
        return DesiredState(
            blocked_sources=frozenset(blocked),
            waf_denied_sources=frozenset(denied),
            rate_limited=rates,
            login_controls=logins,
            contracts=tuple(sorted(contracts.values(), key=lambda c: c.route)),
            geo_inbound=frozenset(geo["inbound"]),
            geo_outbound=frozenset(geo["outbound"]),
            geo_watch=frozenset(
                p.intent.target.country_code
                for p in self.repo.in_states(frozenset({S.EXPIRING, S.ROLLBACK_PENDING}))
                if isinstance(p.intent.target, CountryTarget) and not p.intent.target.simulated
            ),
        )

    def reconcile(self) -> ReconcileReport:
        with self._cycle:
            with self._lock:
                now = self.clock()
                report = ReconcileReport(at=now)
                error = self._guarded("expiry", lambda: self._sweep_expiry(now, report))
                desired = self.desired_state(now)
                before = {p.policy_id: p.state for p in self.repo.in_states(DEVICE_STATES)}
                self._deadline = {k: v for k, v in self._deadline.copy().items() if k in before}
                geo_error = self._publish_geo(desired)
            observed: dict[str, ObservedState] = {}
            applied: dict[str, ApplyReport] = {}
            for b in self.backends:
                try:
                    rep = b.reconcile(desired)
                except Exception as exc:  # backend errors must not kill the loop
                    log.warning("backend_reconcile_error", backend=b.name, error=str(exc))
                    rep = ApplyReport(backend=b.name, ok=False, error=str(exc), ambiguous=True)
                applied[b.name] = rep
                report.reports.append(rep)
                try:
                    obs = b.observe()
                except Exception as exc:
                    obs = ObservedState(backend=b.name, reachable=False, error=str(exc))
                observed[b.name] = obs
                report.observed.append(obs)
            # Each device hears from us as long as *it* can be managed. Were one silent device to
            # stop all heartbeats, FW01 would flush its blocks because the WAF is down.
            # This comes before the probes, which can be slow.
            for b in self.backends:
                if not observed[b.name].reachable:
                    continue
                self._reconciled.add(b.name)
                beat = getattr(b, "heartbeat", None)
                if callable(beat):
                    try:
                        beat()
                        report.heartbeat = True
                    except Exception as exc:
                        log.warning("heartbeat_failed", backend=b.name, error=str(exc))
            self._probe_s, self._service_silent = 0.0, False
            late = self._guarded(
                "advance",
                lambda: self._advance(now, desired, applied, observed, report, before, geo_error),
            )
            self.bookkeeping_error = late or error
            self.last_report = report
            self.last_cycle = time.monotonic()
            return report

    def _guarded(self, step: str, fn: Callable[[], None]) -> str | None:
        """A full disk or locked database must not keep restrictions in force: what the devices
        should enforce is computed from the clock, so bookkeeping can catch up later."""
        try:
            fn()
        except Exception as exc:
            log.exception("policy_bookkeeping_failed", step=step)
            return f"{step}: {type(exc).__name__}"
        return None

    # ---------------------------------------------------------------- helpers
    def _start_apply(self, p: Policy, actor: str, now: datetime, note: str) -> Policy:
        return p.with_state(S.APPLYING, actor, now, note).activate(now)

    def _sweep_expiry(self, now: datetime, report: ReconcileReport) -> None:
        for p in self.repo.in_states(OWNING_STATES | {S.VALIDATED, S.PENDING_APPROVAL}):
            if not self._expired(p, now) and not (
                p.state is S.PENDING_APPROVAL
                and p.intent.duration_s
                and now - p.created_at > timedelta(seconds=p.intent.duration_s)
            ):
                continue
            target = S.EXPIRED if p.state in (S.VALIDATED, S.PENDING_APPROVAL) else S.EXPIRING
            if p.state is S.APPLYING:
                target = S.UNKNOWN  # resolved next cycle, then expired
            self._transition(p, target, "expiry", now, "duration elapsed", report)

    def _observed_has(self, p: Policy, obs: ObservedState) -> bool | None:
        t = p.intent.target
        match p.kind:
            case PolicyKind.GEO_BLOCK:
                if isinstance(t, CountryTarget) and not t.simulated:
                    present = [_geo_field(obs, d) for d in _directions(t)]
                    if any(x is None for x in present):
                        return None
                    return all(t.country_code in x for x in present if x is not None)
                if obs.blocked_sources is None or not isinstance(t, CountryTarget):
                    return None
                members = self.validator.geo_members(t)
                return bool(members) and members <= obs.blocked_sources
            case PolicyKind.SOURCE_BLOCK:
                return (
                    None
                    if obs.blocked_sources is None
                    else (isinstance(t, SourceTarget) and t.source_ip in obs.blocked_sources)
                )
            case PolicyKind.WAF_DENY:
                return (
                    None
                    if obs.waf_denied_sources is None
                    else (isinstance(t, SourceTarget) and t.source_ip in obs.waf_denied_sources)
                )
            case PolicyKind.RATE_LIMIT:
                return (
                    None
                    if obs.rate_limited is None
                    else (isinstance(t, SourceTarget) and t.source_ip in obs.rate_limited)
                )
            case PolicyKind.LOGIN_CONTROL:
                if obs.login_controls is None or not isinstance(t, SourceTarget):
                    return None
                served = obs.login_controls.get(t.source_ip)
                # a deny also covers a throttle on the same source
                return served is p.intent.rate_profile or served is RateProfile.LOGIN_DENY
            case PolicyKind.HTTP_CONTRACT:
                return (
                    None
                    if obs.contracts is None
                    else (isinstance(t, ContractTarget) and t in obs.contracts)
                )
            case _:
                return None

    def _desired_has(self, p: Policy, d: DesiredState) -> bool:
        t = p.intent.target
        if isinstance(t, SourceTarget):
            return {
                PolicyKind.SOURCE_BLOCK: t.source_ip in d.blocked_sources,
                PolicyKind.WAF_DENY: t.source_ip in d.waf_denied_sources,
                PolicyKind.RATE_LIMIT: t.source_ip in d.rate_limited,
                PolicyKind.LOGIN_CONTROL: t.source_ip in d.login_controls,
            }.get(p.kind, False)
        if isinstance(t, ContractTarget):
            return t in d.contracts
        if isinstance(t, CountryTarget) and p.kind is PolicyKind.GEO_BLOCK and not t.simulated:
            return all(
                t.country_code in (d.geo_inbound if x == "inbound" else d.geo_outbound)
                for x in _directions(t)
            )
        if isinstance(t, CountryTarget) and p.kind is PolicyKind.GEO_BLOCK:
            members = self.validator.geo_members(t)
            return bool(members) and members <= d.blocked_sources
        return False

    def _advance(
        self,
        now: datetime,
        desired: DesiredState,
        applied: dict[str, ApplyReport],
        observed: dict[str, ObservedState],
        report: ReconcileReport,
        before: dict[str, PolicyState],
        geo_error: str | None = None,
    ) -> None:
        tracked = self.repo.in_states(DEVICE_STATES)
        self._probed = {p.policy_id: self._probed.get(p.policy_id, 0.0) for p in tracked}
        for p in sorted(tracked, key=lambda q: self._probed[q.policy_id]):  # longest unprobed first
            if before.get(p.policy_id) is not p.state:
                continue  # new or changed while the devices were contacted: not in ``desired``
            try:
                self._advance_one(p, now, desired, applied, observed, report, geo_error)
            except _ChangedMeanwhile:
                log.info("policy_changed_during_cycle", id=p.policy_id)

    def _advance_one(
        self,
        p: Policy,
        now: datetime,
        desired: DesiredState,
        applied: dict[str, ApplyReport],
        observed: dict[str, ObservedState],
        report: ReconcileReport,
        geo_error: str | None,
    ) -> None:
        if p.kind is PolicyKind.WATCH:
            if p.state in (S.APPLYING,):
                p = self._transition(p, S.APPLIED_UNVERIFIED, "controller", now, "", report)
                self._transition(
                    p,
                    S.ENFORCED,
                    "controller",
                    now,
                    "watchlist active",
                    report,
                    verification={"readback": True, "traffic": "n/a"},
                )
            elif p.state in (S.EXPIRING, S.ROLLBACK_PENDING):
                final = S.EXPIRED if p.state is S.EXPIRING else S.ROLLED_BACK
                self._transition(p, final, "controller", now, "watch ended", report)
            return
        backend = self.backend_for(p.kind)
        if backend is None:
            if p.state is S.APPLYING:
                self._transition(p, S.FAILED, "controller", now, "no backend", report)
            return
        rep, obs = applied.get(backend.name), observed.get(backend.name)
        has = self._observed_has(p, obs) if obs and obs.reachable else None

        if p.state in (S.EXPIRING, S.ROLLBACK_PENDING):
            still_owned = self._desired_has(p, desired)
            if has is False or (has is True and still_owned):
                final = S.EXPIRED if p.state is S.EXPIRING else S.ROLLED_BACK
                note = (
                    "removal confirmed by read-back"
                    if has is False
                    else ("still owned by another active policy")
                )
                self._transition(p, final, "reconciler", now, note, report)
            elif has is None and rep and rep.ambiguous:
                pass  # stay; retried next cycle
            return

        if p.state is S.FAILED:
            if self._expired(p, now):
                self._transition(p, S.EXPIRED, "expiry", now, "expired while failed", report)
                return
            n = self._attempts.get(p.policy_id, 0)
            if n < MAX_APPLY_ATTEMPTS:
                self._transition(p, S.APPLYING, "reconciler", now, f"retry {n + 1}", report)
            return

        if p.state is S.APPLYING and geo_error and _is_real_geo(p):
            self._attempts[p.policy_id] = MAX_APPLY_ATTEMPTS  # deterministic: no retry
            self._transition(p, S.FAILED, "reconciler", now, geo_error, report)
            return
        if p.state is S.APPLYING:
            if rep is None or rep.ambiguous:
                self._transition(
                    p, S.UNKNOWN, "reconciler", now, (rep.error or "") if rep else "", report
                )
                return
            if not rep.ok:
                self._attempts[p.policy_id] = self._attempts.get(p.policy_id, 0) + 1
                self._transition(
                    p, S.FAILED, "reconciler", now, rep.error or "apply failed", report
                )
                return
            p = self._transition(p, S.APPLIED_UNVERIFIED, "reconciler", now, "applied", report)
            p = self._kill_states(p, backend)

        if (
            p.state is S.ENFORCED
            and rep is not None
            and isinstance(p.intent.target, SourceTarget)
            and str(p.intent.target.source_ip) in rep.added
        ):
            # The device had lost this entry (e.g. firewall reboot); desired state restored it.
            # Connections opened in the gap would otherwise go on.
            p = self._store_verification(p, {"restored_at": now.isoformat()})
            p = self._kill_states(p, backend)
            self.audit.record(
                "reconciler", "policy.restored", p.policy_id, {"backend": backend.name}
            )
            report.transitions.append((p.policy_id, "enforced", "restored"))

        if p.state in (S.APPLIED_UNVERIFIED, S.UNKNOWN, S.ENFORCED):
            if self._expired(p, now):
                # Expired while APPLYING, sweep deferred it to UNKNOWN rather than
                # EXPIRING (the apply/observe for this cycle was still in flight). Now
                # that this cycle's read-back is in, route it to EXPIRING instead of
                # treating a stale "still blocked" observation as grounds to enforce it.
                self._transition(p, S.EXPIRING, "reconciler", now, "expired", report)
                return
            if has is True:
                if p.state is not S.ENFORCED:
                    self._verify_and_enforce(p, now, report)
            elif has is False:
                # e.g. firewall reboot cleared the alias; desired state re-adds it
                if p.state is S.ENFORCED:
                    self._transition(
                        p,
                        S.UNKNOWN,
                        "reconciler",
                        now,
                        "read-back missing; re-applying",
                        report,
                    )
            elif p.state is S.ENFORCED and obs is not None and not obs.reachable:
                self._transition(p, S.UNKNOWN, "reconciler", now, "backend unreachable", report)

    def _kill_states(self, p: Policy, backend: EnforcementBackend) -> Policy:
        sources = self._block_sources(p)
        if not sources:
            return p
        killed = 0
        for src in sorted(sources):
            try:
                killed += backend.kill_states(src)
            except Exception as exc:
                killed = -1
                log.warning("kill_states_failed", error=str(exc))
                break
        return self._store_verification(p, {"states_killed": float(killed)})

    def _block_sources(self, p: Policy) -> frozenset[IPv4Address]:
        t = p.intent.target
        if p.kind is PolicyKind.SOURCE_BLOCK and isinstance(t, SourceTarget):
            return frozenset({t.source_ip})
        if p.kind is PolicyKind.GEO_BLOCK and isinstance(t, CountryTarget):
            return self.validator.geo_members(t)
        return frozenset()

    def _verify_and_enforce(self, p: Policy, now: datetime, report: ReconcileReport) -> None:
        if self._probe_s >= PROBE_BUDGET_S and self._block_sources(p):
            return  # applied, but not proven yet: next cycle
        began = self._probed[p.policy_id] = time.monotonic()
        try:
            self._prove(p, now, report)
        finally:
            self._probe_s += time.monotonic() - began

    def _legitimate_ok(self) -> bool | None:
        """Asked after every source, since the service may go down meanwhile; but a silent agent is
        asked only once per cycle."""
        if self.probe is None or self._service_silent:
            return None
        ok = self.probe.legitimate_ok()
        self._service_silent = ok is None
        return ok

    def _prove(self, p: Policy, now: datetime, report: ReconcileReport) -> None:
        t = p.intent.target
        if p.kind is PolicyKind.GEO_BLOCK and isinstance(t, CountryTarget) and not t.simulated:
            self._verify_real_geo(p, t, now, report)
            return
        verification: dict[str, str | bool | float] = {"readback": True}
        traffic: bool | None = None
        sources = self._block_sources(p)
        if self.probe is not None and sources:
            # Probe every covered source an agent owns; unknown (None) ones are skipped.
            results = [
                r for r in (self.probe.source_blocked(s) for s in sorted(sources)) if r is not None
            ]
            traffic = all(results) if results else None
            verification["probed_sources"] = float(len(results))
            legit = self._legitimate_ok()
            verification["legitimate_ok"] = "unavailable" if legit is None else legit
            if legit is False:
                traffic = None  # cannot distinguish a block from an outage
                verification["note"] = "legitimate probe failed: service problem, not proof"
        if p.kind in (
            PolicyKind.RATE_LIMIT,
            PolicyKind.WAF_DENY,
            PolicyKind.HTTP_CONTRACT,
            PolicyKind.LOGIN_CONTROL,
        ):
            traffic = True  # WAF helper runs positive/negative self-tests before reporting
            verification["traffic"] = "waf_helper_selftest"
        if traffic is None:
            verification.setdefault("traffic", "unverified")
            self._store_verification(p, verification)
            return
        verification["traffic"] = "blocked" if traffic else "NOT blocked"
        if traffic:
            p = self._store_verification(p, verification)
            p = self._transition(p, S.ENFORCED, "reconciler", now, "read-back + traffic", report)
            if self.on_enforced:
                self.on_enforced(p)
        else:
            self._store_verification(p, verification)

    def _publish_geo(self, desired: DesiredState) -> str | None:
        """Expose the desired real-country networks for FW01 to pull (ADR-036). A list
        over the network budget is not published; the previous one stays."""
        if self.geo is None:
            return None
        errors = []
        for d in DIRECTIONS:
            try:
                self.geo.publish(d, desired.geo_inbound if d == "inbound" else desired.geo_outbound)
            except ValueError as exc:
                errors.append(f"geo {d}: {exc}")
        return "; ".join(errors) or None

    def _verify_real_geo(
        self, p: Policy, t: CountryTarget, now: datetime, report: ReconcileReport
    ) -> None:
        """Read-back already holds. Inbound has no traffic to test (no real-country
        connection reaches the lab), so it stays APPLIED_UNVERIFIED; outbound is tested
        with one connect into the country plus one control connect elsewhere."""
        last = self._geo_probed.get(p.policy_id)
        if last is not None and now - last < GEO_PROBE_INTERVAL:
            return
        self._geo_probed[p.policy_id] = now
        dirs = _directions(t)
        v: dict[str, str | bool | float] = {"readback": True}
        verified = True
        if "inbound" in dirs:
            v["traffic_inbound"] = "n/a: no real-country inbound traffic reaches the lab"
            verified = False
        if "outbound" in dirs:
            ok, note = self._egress_blocked(t.country_code)
            v["traffic_outbound"] = note
            verified = verified and ok is True
        v["traffic"] = "blocked (outbound egress probe)" if verified else "read-back only"
        p = self._store_verification(p, v)
        if verified:
            p = self._transition(
                p, S.ENFORCED, "reconciler", now, "read-back + egress probe", report
            )
            if self.on_enforced:
                self.on_enforced(p)

    def _egress_blocked(self, cc: str) -> tuple[bool | None, str]:
        g = self.validator.cfg.geo_enforcement
        if self.probe is None or self.geo is None or g.egress_source is None:
            return None, "unverified: no egress probe configured"
        blocked_now = self.desired_state(self.clock()).geo_outbound | {cc}
        inside = [n for n, e in g.egress_targets.items() if self.geo.country_of(e.address) == cc]
        control = [
            n
            for n, e in g.egress_targets.items()
            if self.geo.country_of(e.address) not in blocked_now
        ]
        if not inside:
            return None, f"unverified: no egress probe target in {cc}"
        if not control:
            return None, "unverified: no control target outside the blocked countries"
        ctl = self.probe.egress_connects(g.egress_source, control[0])
        if ctl is not True:
            return None, f"unverified: control {control[0]} did not connect (outage, not proof)"
        res = [self.probe.egress_connects(g.egress_source, n) for n in inside]
        if any(r is None for r in res):
            return None, "unverified: egress probe unavailable"
        if any(res):
            return False, f"NOT blocked: {inside} connected"
        return True, f"blocked: {', '.join(inside)}; control {control[0]} connected"

    def _store_verification(self, p: Policy, v: dict[str, str | bool | float]) -> Policy:
        with self._lock:
            self._unchanged(p)
            p = p.model_copy(update={"verification": {**p.verification, **v}})
            self.repo.save(p)
        return p

    def _unchanged(self, p: Policy) -> None:
        stored = self.repo.get(p.policy_id)
        if stored is None or stored.state is not p.state:
            raise _ChangedMeanwhile(p.policy_id)

    def _transition(
        self,
        p: Policy,
        target: PolicyState,
        actor: str,
        now: datetime,
        note: str,
        report: ReconcileReport,
        verification: dict[str, str | bool | float] | None = None,
    ) -> Policy:
        old = p.state
        with self._lock:
            self._unchanged(p)
            p = p.with_state(target, actor, now, note)
            if verification:
                p = p.model_copy(update={"verification": {**p.verification, **verification}})
            self._save(p, f"{old}->{target}")
        report.transitions.append((p.policy_id, str(old), str(target)))
        return p

    def _save(self, p: Policy, action: str) -> None:
        self.repo.save(p)
        self.audit.record(
            actor=p.history[-1].actor if p.history else p.intent.requested_by,
            action=f"policy.{action}",
            subject=p.policy_id,
            detail={
                "kind": p.kind,
                "state": p.state,
                "target": p.intent.target.model_dump(mode="json"),
            },
        )
        log.info("policy", id=p.policy_id, kind=p.kind, state=p.state, action=action)

    def _get(self, policy_id: str) -> Policy:
        p = self.repo.get(policy_id)
        if p is None:
            raise PolicyError(f"unknown policy {policy_id}")
        return p


def _directions(t: CountryTarget) -> tuple[Direction, ...]:
    return DIRECTIONS if t.direction == "both" else (t.direction,)


def _geo_field(obs: ObservedState, d: Direction) -> frozenset[str] | None:
    return obs.geo_inbound if d == "inbound" else obs.geo_outbound


def _is_real_geo(p: Policy) -> bool:
    t = p.intent.target
    return p.kind is PolicyKind.GEO_BLOCK and isinstance(t, CountryTarget) and not t.simulated
