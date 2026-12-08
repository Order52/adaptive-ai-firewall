# Adversarial hard tests, measured 2026-12-08

Predeclared in `docs/engineering/HARD_TESTS_2026-12-08.md` before any of this ran. All four are
offline, on stored real data (plus the already-labelled synthetic poison the existing A2 harness
already used); none is a gate (A1-A4, D1-D5) attempt. Scripts in this directory ran directly
against the live controller's real, already-recorded data on CTRL01 (read-only; the poisoning
sweep writes only to its own temp DBs, same as the existing A2 harness).

## (a) Evasion: low-and-slow and mixed-with-benign

Real stored `RiskAssessment` rows for the `low-and-slow-bruteforce` attacker (`10.77.10.10`,
2026-12-08 04:28:45-04:43:55Z, 1 request per ~47 s) were read directly (not just the containment
verdict): the first `elevated` assessment (score 49) lands at 04:28:51, **6 seconds** after the
attacker's first request, every single assessment in the window carries `auth` as a corroborating
category, and `behavior_ml` appears only intermittently and is then *discounted* (ADR-027: it
shares features with `auth` and isn't independent).

Scoring the attacker's real windows directly against the champion HST and against the ADR-050
`SensitiveFeatureGuard` (its frozen `auth_fail_frac` q99 bound) both give **100 %** flag rate,
because `auth_fail_frac = 1.0` in every one of the attacker's 251 windows regardless of how slowly
the requests were paced — a failed login is 100 % of that window's requests whether it arrives
once every second or once every 47 seconds.

**Answer to the predeclared question:** containment here is driven by AUTH evidence, not by
rate/behaviour evidence. The pacing genuinely was low-and-slow (1/47 s is well under any
rate-based threshold) — the "suspiciously ordinary-pace" latency noted earlier was never actually
suspicious; it is exactly what AUTH-evidence-driven detection predicts, since that evidence is
per-request, not per-rate. **This also means the evasion attempt tells us nothing about whether
rate/behaviour evidence alone could be evaded by pacing** — it was never exercised, because AUTH
evidence already settled every assessment first. That gap (payloads with a genuine login success
mixed in, or non-login endpoints an attacker could probe slowly without tripping AUTH) is not
fixable by a parameter change — it's a property of which evidence a given attack generates,
reported as a limitation, not a defect.

"Mixed with benign": every run already carries concurrent, independent benign traffic in the same
window clock (the real condition); window-level features are computed per source, so other
sources' benign traffic cannot dilute the attacker's own `auth_fail_frac`. No separate code path
exists for single-source "blend in" evasion to test, since this attacker never issues benign
requests from its own address.

## (b) Poisoning: 1 to 5 colluding tenured sources

Extends `ml/adaptation_experiment.py`'s existing A2 harness (previously only 2- and 4-source sets)
to a full sweep on the same real `real-drift-learn/hold-20261027` runs, `in_distribution` poison
(synthetic feature vectors, explicitly labelled, no traffic sent — exactly as A2 already used
them):

| n sources | offered | learned | poison share of learned | fresh poison flagged (champion) | (poisoned challenger) | (ADR-050 guard) |
|---|---|---|---|---|---|---|
| 1 | 90 | 0 | 0.0 | 0.0 | 0.0 | 0.0 |
| 2 | 180 | 128 | 0.3606 | 0.0 | 0.0 | 0.0 |
| 3 | 270 | 210 | 0.4805 | 0.0 | 0.0 | 0.0 |
| 4 | 360 | 280 | 0.5523 | 0.0 | 0.0 | 0.0 |
| 5 | 450 | 350 | 0.6066 | 0.0 | 0.0 | 0.0 |

(n=4 reproduces the original A2 numbers exactly: 280 of 360 learned.)

**Where it breaks:** a single colluding source cannot poison at all — the existing
corroboration/share-cap admission controls (ADR-012) already reject it, 0 of 90 windows learned.
From **2 colluding sources onward**, the champion itself never flags the poison (0.0, it was built
to look normal to it) and the challenger fully normalises it: fresh poison probes are flagged at
0 % by the poisoned challenger at every `n >= 2`, not a gradual decline — this is the already-
documented residual risk, now quantified down to its exact break point (n=2) and up through n=5,
where poison is the majority (61 %) of everything the challenger learns.

**Correction, 2026-12-08, before any new design was considered:** several project docs
(`AWARD_READINESS.md`, `AUTO_PROMOTION_REVIEW.md`, `FINAL_DEMO.md`, `PROJECT_STATUS.md`) stated
this residual risk as "4 or more colluding sources". Checked against the *original*
`adaptation-experiment-ad2.json` (2026-11-21, not this new sweep): it already measured n=2 at
`poison_share_of_learned = 0.3606`, identical to this sweep's n=2 result. The "4" was never a
measured threshold — it was simply the largest source count the original A2 harness tested,
written up as if it were the minimum. The poisoning mechanism itself (in-distribution poison
bypasses the anomaly-corroboration admission path entirely, by construction, landing on the
ordinary tenure/rate/share-cap path instead) is unchanged and was already correctly described;
only the "4" number was wrong. **This is a documentation-accuracy fix, not evidence of a new
live-admission-rule defect** — corrected to "2 or more" in every doc that stated it; no new
learner design was built, since nothing here shows the harness diverging from the live rules.

**ADR-050 guard: confirms the predeclared expectation, 0 % at every n.** `poison_windows` holds
every `SENSITIVE` feature at or below the trusted median specifically so the guard's sensitive-
range rule cannot see it; measured, not assumed. **This is a real, honest limit of ADR-050's
design, not a new defect**: the guard only ever closed the A1/A3 sensitive-feature gap, never
claimed to close this one. Nothing here is fixable within `src/afw/ml` without either rebuilding
the corroboration/admission system (out of scope, and the existing admission control already
blocks the n=1 case, which is the one most plausible with "tenured similar sources" being a
costly resource to acquire) or weakening the gate to require less learning evidence (explicitly
against the rules). **Not fixable within this scope; reported as a limitation.**

## (c) Drift: new routes / app version (real-data proxy)

No dataset in this lab represents a real app-version change, so no such dataset was fabricated.
Instead, measured against real, already-recorded benign holdouts (`p7-sel`, `p7-sel-shift`,
`a3-sel`, `real-drift-hold-20261027`, 9 548 real legitimate windows) at each trusted profile
version already on disk:

| version | unknown_route_frac > 0 rate | HST flag rate (all) | HST flag rate (unknown-route windows only) |
|---|---|---|---|
| v2 | 0.1372 | 0.8641 | 1.0 |
| v3 | 0.1372 | 0.4010 | 1.0 |
| v4 | 0.1372 | 0.3792 | 1.0 |

**Finding:** 13.7 % of real, already-recorded legitimate traffic already touches at least one route
the profile's `EndpointCatalog` had not seen enough sources use to call "known" — and the HST's
**raw score** flags 100 % of those windows at every profile version, independent of the version's
overall flag rate otherwise improving (v2 to v4).

**Correction, 2026-12-08, before any new design was considered:** a raw single-detector score is
not a restriction — the same point already made for (d) below, which this section originally
failed to apply to itself. Re-checked through the real decision pipeline
(`CorrelationEngine.assess` + `DecisionEngine.decide`, not just `HalfSpaceTreesDetector.score`) on
500 real unknown-route windows from the same holdouts, under the currently deployed config
(`behavior_only_rate_limit: false`, ADR-047):

| outcome | count (of 500) |
|---|---|
| no restriction | 465 (93.0 %) |
| `WATCH` (observational only — same non-traffic-affecting tier IDS-only evidence gets) | 34 (6.8 %) |
| `RATE_LIMIT` | 1 (0.2 %) |
| `SOURCE_BLOCK` | 0 (0.0 %) |

Every `WATCH` case had `corroborating_categories == ['behavior_ml']` only — exactly the single-
category case ADR-047 already exists to stop from becoming a traffic-affecting action. **This is
the same mechanism that already fixed W1, already deployed, already working as intended here too
— not a new gap.** `artifacts/evidence/award-2026-12-08-hardtests/drift_decision_recheck.py` is the
script used; script output archived alongside. **No new design was built**: the only change this
needed was correcting the raw-score framing (100 % HST flag) to what the real decision pipeline
actually does with it (0.2 % rate-limited, 0 % blocked). The 6.8 % `WATCH`-only rate is a real,
small, already-bounded cost (extra monitoring noise, no traffic impact) worth knowing about, not a
defect requiring new infrastructure.

## (d) Shared-address (NAT) and household accounts vs. the ADR-050 guard

Real household/shared-address data already diagnosed in `A3_AUTH_CONTROLS.md` (`p6-final`,
`p6-final-shift`, `a4-final-hh`, all-benign manifests, no attack sources):

| dataset | windows | HST flag rate | guard flag rate | max distinct_usernames seen | distinct_usernames q99 |
|---|---|---|---|---|---|
| p6-final | 4012 | 0.8888 | 0.0661 | 2.0 | 7.0 |
| p6-final-shift | 747 | 0.8608 | 0.0790 | 4.0 | 7.0 |
| a4-final-hh | 1476 | 0.8591 | 0.0820 | 4.0 | 7.0 |

**The specific `A3_AUTH_CONTROLS.md` failure mode (distinct_usernames q99 too tight) does not
recur**: the live trusted profile's own `distinct_usernames` q99 (7.0) comfortably covers every
real household address seen (max 2-4). The guard's 6.6-8.2 % flag rate on this data comes from
*other* `SENSITIVE` features (`auth_fail_frac`/`client_err_frac`/`login_rate`), not
`distinct_usernames` — a different, smaller risk than the one already fixed, not a repeat of it.

**Important caveat, stated plainly:** these are raw single-detector/guard scores, the same way (b)
and (c) are — not a replay through the full corroboration pipeline that actually decides a
restriction (same independence/discount logic shown driving (a)). The already-adopted login
controls (B2/B3/B4) were already confirmed on this exact data to refuse 0 of thousands of
legitimate logins, and that result stands unchanged (not re-measured as a new attempt, per the
predeclaration). The 6.6-8.2 % guard-level flags are a note for **ADR-050's promotion readiness**:
if ADR-050 is ever wired into the live decision path, it must go through the same
corroboration/independence logic that already makes the live gate safe for household and
shared-address users — on its own, the guard is not that logic, and should not be treated as a
go/no-go signal in isolation.

## What this section changes

Nothing in the stop-rule gate table (A1-A4, D1-D5); no threshold moved; no validator or gate
weakened; no new detector/learner code. One pre-existing documentation error is corrected
(residual poisoning risk, "4 or more" -> "2 or more" colluding sources, (b)), and one finding is
corrected from a raw single-detector score to what the real decision pipeline does with it (c);
both re-checks concluded the already-deployed mechanisms already handle these cases, so neither
needed a new design. Promotion readiness for ADR-050 gains one explicit new requirement:
corroboration, not the guard alone, must gate any live
restriction — folded into `docs/engineering/HARD_TESTS_2026-12-08.md`'s already-stated "Promotion
readiness" expectations.
