"""Session detector (ADR-056): is this source behaving like a person using the application?

Learns from legitimate users only, so every attack is one it has never been shown. It looks at a
source's whole recent session rather than 30 s of it, and at the *order* of its requests: people
follow links, tools do not. Inputs are limited to what the source did; its address, zone, client
name and any WAF verdict are deliberately not used (docs/engineering/SESSION_DETECTOR.md).
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from itertools import pairwise

import numpy as np
from sklearn.covariance import LedoitWolf
from sklearn.ensemble import IsolationForest

from afw.domain.events import AuthOutcome, HttpObservation
from afw.ml.security_path import wilson_lower
from afw.telemetry.routes import is_unknown

MIN_REQUESTS = 8  # fewer is not a session: nothing is claimed about it
MAX_REQUESTS = 500  # newest requests judged, so a flood cannot make judging it expensive
NEW_VISIT_S = 300.0  # a longer pause starts a new visit
SMOOTHING = 0.5
START = "start"

SESSION_FEATURES: dict[str, str] = {
    "surprise": "how unlike real users' page order this is (bits per step)",
    "pace": "typical speed between requests",
    "volume": "requests per minute",
    "breadth": "different pages per minute",
    "repetition": "share of steps that repeat the same request",
    "failures": "share of requests refused or not found",
    "failed_logins": "failed logins",
    "failed_accounts": "different accounts with failed logins",
    "size": "requests larger than users send to the same page",
    "regularity": "machine-like even timing",
}
FEATURE_ORDER = tuple(SESSION_FEATURES)


def _step(o: HttpObservation) -> str:
    """A request as a navigation step: what was asked for and whether it worked."""
    route = "unknown" if is_unknown(o.route) else o.route
    return f"{o.method} {route} {'ok' if o.status < 400 else 'refused'}"


def _place(o: HttpObservation) -> str:
    return f"{o.method} {'unknown' if is_unknown(o.route) else o.route}"


@dataclass
class Navigation:
    """First-order Markov model of page order, plus the request sizes users send to each page."""

    steps: dict[str, Counter[str]] = field(default_factory=lambda: defaultdict(Counter))
    vocabulary: set[str] = field(default_factory=set)
    size: dict[str, tuple[float, float]] = field(default_factory=dict)

    def fit(self, sources: Iterable[Sequence[HttpObservation]]) -> Navigation:
        sizes: dict[str, list[float]] = defaultdict(list)
        for obs in sources:
            previous, at = START, None
            for o in obs:
                step = _step(o)
                if at is not None and (o.observed_at - at).total_seconds() > NEW_VISIT_S:
                    previous = START
                self.steps[previous][step] += 1
                self.vocabulary.add(step)
                sizes[_place(o)].append(math.log1p(o.bytes_in))
                previous, at = step, o.observed_at
        for place, values in sizes.items():
            self.size[place] = (float(np.median(values)), float(np.quantile(values, 0.99)))
        return self

    def surprise(self, obs: Sequence[HttpObservation]) -> float:
        """Mean bits per step. The first request is not judged: a window may begin mid-visit."""
        size = len(self.vocabulary) + 1  # one slot for "never seen"
        steps = [_step(o) for o in obs]
        bits = []
        for previous, step in pairwise(steps):
            seen = self.steps.get(previous, Counter())
            p = (seen[step] + SMOOTHING) / (seen.total() + SMOOTHING * size)
            bits.append(-math.log2(p))
        return float(np.mean(bits)) if bits else 0.0

    def oversize(self, obs: Sequence[HttpObservation]) -> float:
        """Mean excess over the 99th percentile users send to that page (log bytes)."""
        fallback = max((q for _, q in self.size.values()), default=0.0)
        return float(
            np.mean(
                [
                    max(0.0, math.log1p(o.bytes_in) - self.size.get(_place(o), (0.0, fallback))[1])
                    for o in obs
                ]
            )
        )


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
        nav.oversize(obs),
        -math.log(cv + 0.05),
    ]


class SessionModelKind(StrEnum):
    DEVIATION = "deviation"  # sum of squared one-sided deviations
    ISOLATION_FOREST = "isolation_forest"
    COVARIANCE = "covariance"  # one-sided Mahalanobis distance


class SessionModel:
    """One-class model over session features. ``score`` is unitless; only ``threshold`` gives it
    meaning, and that is set from legitimate users the model was not fitted on."""

    def __init__(self, kind: SessionModelKind, length_s: int, seed: int = 7) -> None:
        self.kind = kind
        self.length_s = length_s
        self.seed = seed
        self.nav = Navigation()
        self.threshold = math.inf
        self.median = np.zeros(len(FEATURE_ORDER))
        self.scale = np.ones(len(FEATURE_ORDER))
        self._forest: IsolationForest | None = None
        self._precision: np.ndarray | None = None

    def fit(self, rows: np.ndarray) -> SessionModel:
        self.median = np.median(rows, axis=0)
        # Distance from the middle user to the 99th percentile; floored, so that a feature benign
        # users never vary in cannot turn a hair's breadth into an alarm.
        self.scale = np.maximum(np.quantile(rows, 0.99, axis=0) - self.median, 0.1)
        z = self.deviations(rows)
        if self.kind is SessionModelKind.ISOLATION_FOREST:
            self._forest = IsolationForest(n_estimators=200, random_state=self.seed).fit(z)
        elif self.kind is SessionModelKind.COVARIANCE:
            self._precision = LedoitWolf().fit(z).precision_
        return self

    def deviations(self, rows: np.ndarray) -> np.ndarray:
        """One-sided: being slower, calmer or more successful than usual is never suspicious."""
        z: np.ndarray = np.clip((rows - self.median) / self.scale, 0.0, 20.0)
        return z

    def score(self, rows: np.ndarray) -> np.ndarray:
        z = self.deviations(np.atleast_2d(rows))
        if self._forest is not None:
            return np.asarray(-self._forest.score_samples(z))
        if self._precision is not None:
            return np.asarray(
                np.sqrt(np.einsum("ij,jk,ik->i", z, self._precision, z).clip(min=0.0))
            )
        return np.asarray(np.sqrt((z**2).sum(axis=1)))

    def drivers(self, row: np.ndarray, top: int = 3) -> list[tuple[str, float]]:
        """The features furthest from ordinary users, for the explanation shown to a person."""
        z = self.deviations(np.atleast_2d(row))[0]
        return [(FEATURE_ORDER[i], float(z[i])) for i in np.argsort(-z)[:top] if z[i] > 1.0]
