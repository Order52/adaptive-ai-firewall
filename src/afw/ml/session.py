"""Session detector (ADR-056): is this source behaving like a person using the application?

Learns from legitimate users only, so every attack is one it has never been shown. It looks at a
source's whole recent session rather than 30 s of it, and at the *order* of its requests: people
follow links, tools do not. Inputs are limited to what the source did; its address, zone, client
name and any WAF verdict are deliberately not used, nor is request size: it mostly measures the
client's headers, so it would tell browsers from scripts (docs/engineering/SESSION_DETECTOR.md).
"""

from __future__ import annotations

import math
from collections import Counter, OrderedDict, defaultdict, deque
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from ipaddress import IPv4Address
from itertools import pairwise
from typing import Any

import numpy as np

from afw.domain.events import AuthOutcome, HttpObservation
from afw.features.extract import is_waf_evidence
from afw.ml.security_path import wilson_lower
from afw.telemetry.routes import is_unknown

MIN_REQUESTS = 8  # fewer is not a session: nothing is claimed about it
MAX_REQUESTS = 500  # newest requests judged, so a flood cannot make judging it expensive
NEW_VISIT_S = 300.0  # a longer pause starts a new visit
SMOOTHING = 0.5
BACKOFF = 20.0  # observations a page needs before its own habits outweigh the overall ones
START = "start"
SESSION_S = 60
FORMAT = 1

SESSION_FEATURES: dict[str, str] = {
    "surprise": "how unlike real users' page order this is (bits per step)",
    "pace": "typical speed between requests",
    "volume": "requests per minute",
    "breadth": "different pages per minute",
    "repetition": "share of steps that repeat the same request",
    "failures": "share of requests refused or not found",
    "failed_logins": "failed logins",
    "failed_accounts": "different accounts with failed logins",
    "regularity": "machine-like even timing",
}
FEATURE_ORDER = tuple(SESSION_FEATURES)


def _place(o: HttpObservation) -> str:
    return f"{o.method} {'unknown' if is_unknown(o.route) else o.route}"


@dataclass
class Navigation:
    """First-order Markov model of page order, plus how often each page is refused.

    A step's probability is *where it goes* times *how it turned out*. Judging the two together
    made a known step with a rare outcome (a booking refused for a wrong date) look like a step
    no user had ever taken, which flagged 34 legitimate users (SESSION_DETECTOR.md, version 1).
    """

    steps: dict[str, Counter[str]] = field(default_factory=lambda: defaultdict(Counter))
    visits: Counter[str] = field(default_factory=Counter)
    refusals: Counter[str] = field(default_factory=Counter)

    def fit(self, sources: Iterable[Sequence[HttpObservation]]) -> Navigation:
        for obs in sources:
            previous, at = START, None
            for o in obs:
                place = _place(o)
                if at is not None and (o.observed_at - at).total_seconds() > NEW_VISIT_S:
                    previous = START
                self.steps[previous][place] += 1
                self.visits[place] += 1
                self.refusals[place] += o.status >= 400
                previous, at = place, o.observed_at
        return self

    def _bits(self, previous: str, o: HttpObservation) -> float:
        place = _place(o)
        total = self.visits.total()
        # How popular the page is overall; one extra slot stands for "never seen".
        popular = (self.visits[place] + SMOOTHING) / (total + SMOOTHING * (len(self.visits) + 1))
        seen = self.steps.get(previous, Counter())
        goes = (seen[place] + BACKOFF * popular) / (seen.total() + BACKOFF)
        usual = (self.refusals.total() + SMOOTHING) / (total + 2 * SMOOTHING)
        refused = (self.refusals[place] + BACKOFF * usual) / (self.visits[place] + BACKOFF)
        return -math.log2(goes) - math.log2(refused if o.status >= 400 else 1.0 - refused)

    def surprise(self, obs: Sequence[HttpObservation]) -> float:
        """Mean bits per step. The first request is not judged: a window may begin mid-visit."""
        bits = [self._bits(_place(a), b) for a, b in pairwise(obs)]
        return float(np.mean(bits)) if bits else 0.0


def session_row(obs: Sequence[HttpObservation], nav: Navigation) -> list[float]:
    """The session's features in FEATURE_ORDER; larger always means less like a person."""
    times = np.array([o.observed_at.timestamp() for o in obs])
    gaps = np.maximum(np.diff(times), 0.0)
    minutes = max(times[-1] - times[0], 10.0) / 60.0
    mean_gap = float(gaps.mean())
    cv = float(gaps.std() / mean_gap) if mean_gap > 0 else 0.0
    n = len(obs)
    failed = [o for o in obs if o.auth_outcome is AuthOutcome.FAILURE]
    same = sum(a.method == b.method and a.route == b.route for a, b in pairwise(obs))
    return [
        nav.surprise(obs),
        -math.log(float(np.median(gaps)) + 0.05),
        math.log1p(n / minutes),
        math.log1p(len({o.path for o in obs}) / minutes),
        same / (n - 1),
        wilson_lower(sum(o.status >= 400 for o in obs), n),
        math.log1p(len(failed)),
        math.log1p(len({o.username_hash for o in failed if o.username_hash})),
        -math.log(cv + 0.05),
    ]


class SessionModel:
    """How far a session lies beyond what legitimate users do. The score is the length of its
    one-sided deviations, each measured in "distance from a typical user to the 99th percentile".

    Stored as plain JSON: small, reviewable in a diff, and loading it cannot run code."""

    def __init__(
        self,
        nav: Navigation,
        median: np.ndarray,
        scale: np.ndarray,
        threshold: float,
        length_s: int,
    ) -> None:
        self.nav = nav
        self.median = median
        self.scale = scale
        self.threshold = threshold
        self.length_s = length_s

    @classmethod
    def fit(cls, nav: Navigation, rows: np.ndarray, length_s: int = SESSION_S) -> SessionModel:
        median = np.median(rows, axis=0)
        # Floored, so that a feature users never vary in cannot turn a hair's breadth into an alarm.
        scale = np.maximum(np.quantile(rows, 0.99, axis=0) - median, 0.1)
        return cls(nav, median, scale, math.inf, length_s)

    def deviations(self, rows: np.ndarray) -> np.ndarray:
        """One-sided: being slower, calmer or more successful than usual is never suspicious."""
        z: np.ndarray = np.clip((np.atleast_2d(rows) - self.median) / self.scale, 0.0, 20.0)
        return z

    def score(self, rows: np.ndarray) -> np.ndarray:
        return np.asarray(np.sqrt((self.deviations(rows) ** 2).sum(axis=1)))

    def drivers(self, row: np.ndarray, top: int = 3) -> list[tuple[str, float]]:
        """The features furthest from ordinary users, for the explanation shown to a person."""
        z = self.deviations(row)[0]
        return [(FEATURE_ORDER[i], float(z[i])) for i in np.argsort(-z)[:top] if z[i] > 1.0]

    def to_json(self) -> dict[str, Any]:
        return {
            "format": FORMAT,
            "features": list(FEATURE_ORDER),
            "session_s": self.length_s,
            "threshold": self.threshold,
            "median": self.median.tolist(),
            "scale": self.scale.tolist(),
            "visits": dict(sorted(self.nav.visits.items())),
            "refusals": dict(sorted(self.nav.refusals.items())),
            "steps": {k: dict(sorted(v.items())) for k, v in sorted(self.nav.steps.items())},
        }

    @classmethod
    def from_json(cls, d: dict[str, Any]) -> SessionModel:
        if d.get("format") != FORMAT or d.get("features") != list(FEATURE_ORDER):
            raise ValueError("this session model was made for other features; train it again")
        n = len(FEATURE_ORDER)
        if len(d["median"]) != n or len(d["scale"]) != n:
            raise ValueError("this session model is incomplete")
        counts = [*d["visits"].values(), *d["refusals"].values()]
        counts += [v for step in d["steps"].values() for v in step.values()]
        if (
            not all(type(v) is int and 0 <= v < 2**53 for v in counts)
            or any(n > d["visits"].get(k, 0) for k, n in d["refusals"].items())
            or not sum(d["visits"].values())
        ):
            raise ValueError("this session model has unusable counts")
        if type(d["session_s"]) is not int or not 10 <= d["session_s"] <= NEW_VISIT_S:
            raise ValueError("this session model has an unusable session length")
        numbers = [*d["median"], *d["scale"], d["threshold"]]
        positive = [*d["scale"], d["threshold"]]
        if (
            not all(math.isfinite(x) for x in numbers)
            or not 0 < min(positive) <= max(positive) < 1e3
        ):
            raise ValueError("this session model has an unusable threshold or scale")
        nav = Navigation(
            steps={k: Counter(v) for k, v in d["steps"].items()},
            visits=Counter(d["visits"]),
            refusals=Counter(d["refusals"]),
        )
        return cls(nav, np.array(d["median"]), np.array(d["scale"]), d["threshold"], d["session_s"])


@dataclass(frozen=True)
class SessionFinding:
    """Two judgements in a row put this source beyond the line."""

    score: float
    threshold: float
    drivers: tuple[tuple[str, float], ...]
    # Still beyond the line without failed logins and requests refused on the way, by the WAF or by
    # our own rate limit? If not, it only repeats WAF or AUTH evidence (ADR-027), or our own action.
    independent: bool


@dataclass(frozen=True)
class SessionSighting:
    """What the operator sees: one source's uninterrupted stay beyond the line."""

    source_ip: IPv4Address
    first_seen: datetime
    last_seen: datetime
    strongest: SessionFinding


class SessionTracker:
    """Judges live sources. Bounded: newest requests per source, and least recently seen sources
    are forgotten first, so spraying addresses cannot exhaust memory."""

    def __init__(self, model: SessionModel, max_sources: int = 1000) -> None:
        self.model = model
        self.max_sources = max_sources
        self._recent: OrderedDict[IPv4Address, deque[HttpObservation]] = OrderedDict()
        self._previous: dict[IPv4Address, tuple[datetime, float]] = {}
        self._active: set[IPv4Address] = set()

    def add(self, o: HttpObservation) -> None:
        if o.client_ip not in self._recent:
            if len(self._recent) >= self.max_sources:
                oldest, _ = self._recent.popitem(last=False)
                self._previous.pop(oldest, None)
                self._active.discard(oldest)
            self._recent[o.client_ip] = deque(maxlen=MAX_REQUESTS)
        self._recent.move_to_end(o.client_ip)
        self._recent[o.client_ip].append(o)
        self._active.add(o.client_ip)

    def judge(self, now: datetime) -> dict[IPv4Address, SessionFinding]:
        """Findings for sources active since the last call."""
        since = now - timedelta(seconds=self.model.length_s)
        self._forget(since)
        active, self._active = self._active, set()
        out: dict[IPv4Address, SessionFinding] = {}
        for ip in active:
            obs = sorted(self._recent[ip], key=lambda o: o.observed_at)
            if len(obs) < MIN_REQUESTS:
                continue
            row, score = self._score(obs)
            at, before = self._previous.get(ip, (now, 0.0))
            steady = min(score, before) if at >= since else 0.0
            self._previous[ip] = (now, score)
            if steady > self.model.threshold:
                own = [
                    o
                    for o in obs
                    if not is_waf_evidence(o)
                    and o.auth_outcome is not AuthOutcome.FAILURE
                    and not (o.status in (403, 429) and not o.reached_backend)
                ]
                out[ip] = SessionFinding(
                    score=round(steady, 2),
                    threshold=self.model.threshold,
                    drivers=tuple(self.model.drivers(row)),
                    independent=len(own) == len(obs)
                    or (len(own) >= MIN_REQUESTS and self._score(own)[1] > self.model.threshold),
                )
        return out

    def _forget(self, since: datetime) -> None:
        for ip in list(self._recent):
            kept = [o for o in self._recent[ip] if o.observed_at >= since]
            if kept:
                self._recent[ip] = deque(kept, maxlen=MAX_REQUESTS)
            else:
                del self._recent[ip]
                self._previous.pop(ip, None)
                self._active.discard(ip)

    def _score(self, obs: Sequence[HttpObservation]) -> tuple[np.ndarray, float]:
        row = np.array(session_row(obs, self.model.nav))
        return row, float(self.model.score(row)[0])
