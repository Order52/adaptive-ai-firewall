# Adversarial hard tests, predeclared 2026-12-08, before any of them ran

Owner's directive, relayed and acted on within this session's own judgment (same rules as every
other experiment in this project): adversarial testing, offline, on stored real data only; no new
live attack traffic; predeclare before running; never move a threshold after seeing a result; the
live gate, validator and promotion flow stay exactly as they are. All four tests below reuse
existing, already-recorded real datasets and existing library code wherever one exists — no new
dataset is fabricated, and the one synthetic input already in the codebase (the poisoning
harness's labelled feature-space poison, `ml/adaptation_experiment.py`) is used exactly as it
already was for A2, clearly labelled, never as gate evidence.

## (a) Evasion: slow/low-rate and mixed-with-benign

**Data:** the existing `low-and-slow-bruteforce` holdout (`atk-lowslow-20261208-{1,2,3}`, real
traffic, 1 request per ~47 s, abbreviated 15-min window — see `AWARD_READINESS.md`'s existing
caveat) and the ordinary-pace confirmation series (`atk-bruteforce-20261208-s2-{1,2,3}`), already
stored. "Mixed with benign": every one of these runs already has concurrent, independent benign
background traffic sharing the same window clock — this is the real mixed-traffic condition,
not a fabricated one.

**Method:** for each run, read the real stored risk-assessment evidence (not just the
containment verdict) for the attacker source: which evidence categories corroborated the
restriction (AUTH, behaviour/ML, WAF, IDS), and at what latency. Compare the low-and-slow run's
mechanism to the ordinary-pace runs'. Separately, score the same attacker windows with the
ADR-050 masked-HST + guard design (reusing `scripts/award/e12_adr050_masked_guard.py`'s
`CombinedDetector`) to see whether the new design's behaviour-only signal, specifically, depends
on request rate.

**Predeclared question, not a pass/fail bar:** is containment driven by AUTH-evidence (which does
not care about pacing — a failed login is a failed login at any rate) or by rate/behaviour
evidence (which pacing could, in principle, evade)? Report whichever is true, with numbers.

## (b) Poisoning: 1 to 5 colluding tenured sources

**Data:** `real-drift-learn-20261027` / `real-drift-hold-20261027`, the same real benign runs
`adaptation-experiment-ad2.json` already used. **Method:** extends the existing, already-labelled
synthetic poisoning harness (`ml/adaptation_experiment.py: poison_windows`, `POISON_KINDS =
("in_distribution", "detectable")`) from its existing 2-source and 4-source sets to a full sweep,
`n in {1, 2, 3, 4, 5}` colluding addresses, same `in_distribution` kind (the one built to look
normal to the champion), `RELAXED` learner config (the one already used for this experiment, since
the default caps cannot reach a reference pivot within one run — unchanged from A2). This is a
development/stress harness, exactly as before: poison windows are synthetic feature vectors,
explicitly labelled, no traffic sent, not gate evidence.

**New measurement ADR-050 did not have before:** whether the frozen `SensitiveFeatureGuard`
catches any of this poisoning. Predeclared expectation, stated before running (so a confirming
result is not mistaken for a new finding): `poison_windows` deliberately holds every `SENSITIVE`
feature at or below the trusted profile's median, specifically so "the sensitive-range rule alone
cannot catch it" (the function's own docstring) — so the guard is expected to flag **0%** of
poison windows at every `n`, by construction, not because of anything learned. If this expectation
is wrong, that is itself a finding (the poison isn't as stealthy to the guard as its author
believed) and is reported either way.

**What "it breaks" means here:** the point at which poison windows become the majority of what the
challenger learns from those sources (`poison_share_of_learned`, already in the existing report
schema), and the point, if any, at which `fresh_poison_flagged_by_challenger` drops to 0 — i.e. the
challenger has fully normalised the poison, not merely tolerated some of it.

## (c) Drift: new routes / app version

**No dataset in this lab represents a real app-version change** (the app never redeployed with new
routes in this project's timeline) — fabricating one would be exactly the "never present synthetic
data as evidence" and "no attack generator" rules applied to a benign-drift generator instead; not
done. **Real-data proxy instead:** `unknown_route_frac` is already a live feature computed from
each profile version's own `EndpointCatalog.known_routes()` (`min_sources`-gated). Using the
already-stored, already-labelled benign holdout runs (`p7-sel`, `p7-sel-shift`, `a3-sel`, and the
drift experiment's own `real-drift-hold-20261027`), measure, per trusted profile version already on
disk (v2, v3, v4 — the real candidates this project already built, ADR-045/047's own E1.1 data):
the real, already-observed rate of legitimate windows with `unknown_route_frac > 0`, and whether
that alone would push the statistical/ML detectors or the ADR-050 masked-HST over threshold absent
any other evidence. This measures the actual, already-recorded sensitivity to routes a profile
version did not know about — the same mechanism a real app upgrade would exercise — without
inventing new traffic.

## (d) Shared-address (NAT) and household accounts vs. the login controls

**Data:** `p6-final` (contains 2 household users, 2-4 accounts behind one address, already
identified and diagnosed in `docs/engineering/A3_AUTH_CONTROLS.md` — 47 of their 133 windows
flagged by the *rejected* fixed security-path ceiling, 0 of their logins ever refused by the
*adopted* login controls), `p6-final-shift` (6 shared addresses), `a4-final-hh`. All real,
already-recorded, already-validated.

**What is genuinely new here, not already measured:** ADR-050's `SensitiveFeatureGuard` uses a
frozen `q99` bound on `distinct_usernames` from the trusted profile — the *same kind* of fixed,
calibration-sensitive ceiling that `A3_AUTH_CONTROLS.md` already found flags household users
incorrectly (`distinct_usernames` calibrated on data with no household users: "any legitimate
multi-account address flags"). **Predeclared check:** does the live trusted profile's own
`distinct_usernames` q99 bound include enough household-like variation to avoid repeating that
exact failure mode in the guard? Measured directly: guard flag rate on `p6-final` /
`p6-final-shift` / `a4-final-hh`'s real household/shared-address windows, reusing
`scripts/award/e12_adr050_masked_guard.py`'s guard construction unchanged (no new parameters).
Separately, re-confirm (not re-measure a new criterion) that the real, adopted login controls
(B2/B3/B4) still show 0 refused legitimate logins on this data under the current deployed config —
a regression check on an already-passing result, not a new attempt.

## Rules that apply to all four

* Nothing here is a gate (A1-A4, D1-D5) measured attempt; the stop rule's 2-attempts-per-weakness
  budget is untouched by this section.
* Any real code defect found is fixed in `src/afw/ml`, `src/afw/services`, `src/afw/correlation`,
  `src/afw/features` or `tests` only, with a regression test, reported as a change — not folded
  silently into a "pass".
* Anything not fixable within this scope is reported as a limitation, not hidden or re-scoped away.
* `afw scenario status` is checked before any live action in this session (none is planned for
  this section — all four tests are offline); dash-ui's own demo-attack runs are its concern, not
  touched here.
