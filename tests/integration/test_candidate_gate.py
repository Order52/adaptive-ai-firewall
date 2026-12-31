"""The gate between live traffic and a new trusted profile (``LearningService.build_candidate``).

This is where poisoning would get in, so each protection is shown refusing the thing it exists for.
Synthetic traffic: these are mechanism tests, not results.
"""

from __future__ import annotations

from collections import Counter
from datetime import timedelta
from ipaddress import IPv4Address

import pytest
from conftest import T0, FakeClock
from fixtures.synthetic import traffic
from test_closed_loop import BENIGN, manifest

from afw.container import build_container
from afw.domain.adaptation import Feedback, FeedbackLabel
from afw.domain.common import new_id
from afw.domain.profiles import ProfileStatus
from afw.ml.datasets import Purpose
from afw.services import learning
from afw.services.learning import GateFailed

LIVE = T0 + timedelta(hours=6)
HOUR = 3600
ATTACKER = "10.77.10.23"


@pytest.fixture(scope="module")
def trained(tmp_path_factory):
    """One trained, promoted profile v1, shared: training is the slow part."""
    from conftest import ROOT

    from afw.config import Settings

    s = Settings(config=ROOT / "config" / "lab.yaml", data_dir=tmp_path_factory.mktemp("gate"))
    c = build_container(s, simulated=True)
    c.learning.clock = FakeClock(T0 + timedelta(days=1))
    tr = traffic(1, T0, 1800, BENIGN)
    va = traffic(2, T0 + timedelta(hours=2), 900, BENIGN, attack={ATTACKER: "bruteforce"})
    c.datasets.write(manifest("syn-train", Purpose.TRAIN, tr, BENIGN), tr)
    c.datasets.write(manifest("syn-val", Purpose.VALIDATION, va, BENIGN, [ATTACKER]), va)
    v1 = c.learning.bootstrap("rental", ["syn-train"], ["syn-val"], seed=1).profile.version
    c.learning.promote("rental", v1, "reviewer", "v1")
    return c, v1


_day = 0


def build(c, obs_of, tainted=(), attacks=("syn-val",)):
    """Store a fresh live hour (its own day, so tests do not see each other's) and build from it."""
    global _day
    _day += 1
    start = LIVE + timedelta(days=_day)
    c.events.add_observations(obs_of(start))
    return c.learning.build_candidate(
        "rental",
        start - timedelta(minutes=1),
        start + timedelta(seconds=HOUR + 60),
        {IPv4Address(t) for t in tainted},
        attacks,
        seed=3,
    )


def checks(result) -> dict[str, bool]:
    return {c.name: c.passed for c in result.evaluation.checks}


def learned_from(result) -> int:
    return result.profile.provenance.n_sources


def test_clean_population_passes_and_only_a_human_makes_it_trusted(trained):
    c, v1 = trained
    r = build(c, lambda t: traffic(11, t, HOUR, BENIGN))
    assert r.evaluation.passed, r.evaluation.checks
    assert c.learning.profiles.trusted("rental").version == v1  # passing changes nothing by itself
    v2 = r.profile.version
    c.learning.promote("rental", v2, "reviewer", "ok")
    assert c.learning.profiles.trusted("rental").version == v2
    c.learning.rollback("rental", v1, "reviewer", "back")
    assert c.learning.profiles.trusted("rental").version == v1


def test_without_attack_runs_the_gate_cannot_pass(trained):
    c, v1 = trained
    r = build(c, lambda t: traffic(12, t, HOUR, BENIGN), attacks=())
    assert [n for n, ok in checks(r).items() if not ok] == ["attack_recall_regression"]
    with pytest.raises(GateFailed, match="attack_recall_regression"):
        c.learning.promote("rental", r.profile.version, "reviewer", "please")
    assert c.learning.profiles.trusted("rental").version == v1


def test_no_source_can_dominate_the_profile_or_the_models(trained, monkeypatch):
    """The models used to be trained on the raw windows: one busy source could own them while the
    profile's capped share, which is what the gate reads, still looked healthy."""
    c, _ = trained
    given = {}
    real = learning.train_and_register

    def spy(**kw):
        given.update(train=kw["data"].train_benign, val=kw["data"].val_benign)
        return real(**kw)

    monkeypatch.setattr(learning, "train_and_register", spy)

    def obs(t):  # one address active all hour, the others only briefly, in both time slices
        out = traffic(20, t, HOUR, BENIGN[:1]) + traffic(13, t, 600, BENIGN[1:5])
        return out + traffic(21, t + timedelta(seconds=3000), 500, BENIGN[1:5])

    r = build(c, obs)
    assert checks(r)["max_source_share"]
    for part, windows in given.items():
        share = Counter(v.source_ip for v in windows).most_common(1)[0][1] / len(windows)
        assert share <= 0.36, (part, share)
    assert len(given["train"]) == r.profile.provenance.n_windows  # both learn from the same windows


def test_tainted_waf_flagged_and_confirmed_attack_sources_are_never_learned(trained):
    c, _ = trained
    baseline = learned_from(build(c, lambda t: traffic(14, t, HOUR, BENIGN)))
    assert baseline == len(BENIGN)

    r = build(c, lambda t: traffic(15, t, HOUR, BENIGN), tainted=[BENIGN[0]])
    assert learned_from(r) == baseline - 1

    def one_waf_hit(t):
        obs = traffic(16, t, HOUR, BENIGN)
        i = next(i for i, o in enumerate(obs) if str(o.client_ip) == BENIGN[1])
        obs[i] = obs[i].model_copy(update={"waf_rule_ids": (942100,)})
        return obs

    assert learned_from(build(c, one_waf_hit)) == baseline - 1  # one hit excludes the whole source

    c.learning.adaptation.add_feedback(
        Feedback(
            feedback_id=new_id("fb"),
            app_id="rental",
            source_ip=IPv4Address(BENIGN[2]),
            label=FeedbackLabel.TRUE_POSITIVE,
            author="analyst",
            created_at=T0,
        )
    )
    assert learned_from(build(c, lambda t: traffic(17, t, HOUR, BENIGN))) == baseline - 1


def test_nothing_clean_means_no_candidate(trained):
    c, _ = trained
    with pytest.raises(GateFailed, match="no clean observations"):
        build(c, lambda t: traffic(18, t, 600, BENIGN), tainted=BENIGN)


def test_adapting_needs_a_trusted_profile_first(settings):
    c = build_container(settings, simulated=True)
    with pytest.raises(ValueError, match="no trusted profile"):
        c.learning.build_candidate("rental", T0, T0 + timedelta(hours=1), set())


def test_rejected_and_never_trusted_versions_cannot_be_rolled_back_to(trained):
    c, _ = trained
    r = build(c, lambda t: traffic(19, t, HOUR, BENIGN))
    v = r.profile.version
    with pytest.raises(ValueError, match="previously trusted"):
        c.learning.rollback("rental", v, "reviewer", "skip the gate")
    assert c.learning.reject("rental", v, "reviewer", "no").status is ProfileStatus.REJECTED
