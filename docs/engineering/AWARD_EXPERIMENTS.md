# Award-readiness experiments: predeclaration

Written 2026-12-07 **before any experiment below was run on a new configuration**. Every criterion
is fixed here; none is changed after a result is seen, and a result that fails is reported as a
failure. Stop rule (from the task and `FINAL_YEAR_PLAN.md` §3): at most **two** measured
improvement attempts per weakness. No traffic is generated: everything below replays data that is
already stored on CTRL01 (`/var/lib/afw/datasets`, copied read-only to a scratch directory; the
live controller, its models and its configuration are not touched).

Baseline reproduced locally before this document (`afw experiment evaluate`, trusted profile v2,
11 team runs): M2 FPR 0.5616 [0.4145, 0.7103], legitimate request success 0.5661, containment 1.0.
These equal the stored `final-year-2026-12-06/eval-known-families.json`, so the local replica is
faithful.

## 0. Honesty about what the data can still prove

The 8 HTTP-window team runs (3 brute force, 4 SQL injection, plus the older SQL run) have **already
been seen** under the trusted configuration (D3 failed on them). A fix tested on them again is
**development evidence**, not confirmation. Each experiment therefore also reports where a held-out
benign population exists, and `docs/AWARD_READINESS.md` lists fresh team runs as the confirmation
step. Nothing here is presented as a pass of D3 for the project.

## W1. False positives on legitimate users unlike the training population (gate D3, gate A1)

Two attempts, chosen because each follows from a mechanism already documented, not from the
numbers of this data:

### Attempt 1: better benign coverage in the profile (`E1.1`)

* **Mechanism.** v2 (trusted) was trained on 6 users over 5.4 minutes. v3 (22 users) and v4 (12
  users) are stored candidate profiles trained on varied personas (`p1-train`, `p1-train-6u`, plus
  `real-benign-train2`). `RESULTS.md` §3a: behavioural variety, not head count, removes the false
  positives on unseen users, at a cost in probe sensitivity.
* **Candidate (primary):** frozen profile **v3**, arm M2, default decision rules. **v4** is
  reported as secondary and cannot make the attempt pass on its own.
* **Data:** the 7 HTTP-window runs of the two gated known families (`atk-bruteforce-20261107-{1,2,3}`,
  `atk-sqli-20261109-1`, `atk-sqli-20261126-{2,3}`, `atk-sqli-20261206-2`). None of the benign
  background addresses in them occurs in v3's or v4's training sets (checked in the report).
* **Pass criteria (all must hold):**
  1. `afw experiment scorecard` on this report: `web-bruteforce-login` and `web-sqli-probe` have
     D1, D2 and D3 **PASS**, and D4 **PASS** (the thresholds in `src/afw/ml/scorecard.py`, unchanged).
  2. Pooled containment of M2 on the 7 runs is at least 0.95 (no sensitivity loss on real attacks).
  3. A1 analogue on unseen benign users: the share of benign tumbling windows of these runs that
     v3's HST flags is **at most half** of v2's, and v2's share is at least 0.5 (otherwise
     "not informative", as in A1).

### Attempt 2: restore the documented invariant, behaviour alone is observe-only (`E1.2`)

* **Mechanism.** ADR-043 and the `SafetyConfig.behavior_only_rate_limit` description say that the
  statistical and ML detectors read the same features, so their agreement is not independent
  corroboration, and that an anomaly alone never authorizes a traffic-affecting change. P6
  amendment A2 added the switch for exactly this. The M2 arm still rate limits on agreement
  (`detectors_agree`), which is the only path by which M2 restricts a source with no other
  evidence. M1 has no second detector, so it never takes that path, which is why M1 has zero harm.
* **Candidate:** profile **v2** (trusted, unchanged), arm M2, `safety.behavior_only_rate_limit:
  false` in a scratch copy of `config/lab.yaml`. No code and no threshold changes.
* **Data and pass criteria:** identical to E1.1 (criteria 1 and 2; criterion 3 does not apply, the
  detectors are unchanged).
* **Predicted, written before running:** harm falls to M1's level; containment stays high because
  every attack source also carries WAF or AUTH evidence. The informative outcome is the
  containment and speed that remain without the behaviour-only path, and what M2 then adds over M1.
* The shipped default is **not** flipped by this work whatever the result: it is a safety setting
  ("changing it on a live deployment needs human authorization"). The outcome becomes ADR-047 as a
  proposal for the owner.

## W2. A3 `sensitive_invariance` on `auth_fail_frac` (owner decision open)

* **Setting.** The live challenger checkpoint copied from CTRL01, champion HST of v2 (`mdl-fdeccd4e4e3b`),
  benign holdout `p7-sel,p7-sel-shift,a3-sel`, attack validation `atk-bruteforce-20261107-validation`,
  as in the failed 2026-11-21 evaluation (which this reproduces first). A second benign holdout
  `a4-final,a4-final-shift,a4-final-hh` (unseen by the champion, never learned by the challenger) is
  reported alongside for robustness.
* **Constant for every option:** all other gate checks, tolerances (`sensitive_tolerance` 0.05,
  `recall_tolerance`), matched-base construction and probes are untouched. An option may only
  change the challenger's operating point or what counts as a flag; a deliberately desensitized
  challenger must still fail it (mutation test added with the code, if any code is added).
* **Option B (attempt 1), bounded recalibration:** challenger threshold =
  `min(recalibrated_threshold, champion_threshold)`. Recalibration may make a challenger *stricter*
  than the champion, never *less sensitive*.
* **Option A (attempt 2), judge sensitivity on the whole decision:** a probe counts as flagged if
  the HST flags it **or** the fixed-ceiling security path (`ml/security_path.py`, ceilings are
  configuration, not learned state) flags it. Challenger compared with champion under the same
  definition.
* **Pass criteria per option (all):**
  1. worst per-feature (challenger minus champion) probe flag rate at least -0.05;
  2. `benign_fpr_not_worse` holds as the gate computes it, at the option's operating point;
  3. attack recall on the validation run not below champion minus the tolerance;
  4. usefulness: challenger benign FPR at the operating point is at most **half** of the
     champion's (otherwise promoting it changes nothing). Reported for both holdouts;
  5. the option holds on both benign holdouts.
* Neither option is applied to the gate. The measurement goes into ADR-048 for the owner's decision.

## W3. Attack families with no or too few runs

No improvement attempt is possible without new traffic (ADR-032, ADR-046). Deliverables: replay of
every recorded run through `afw experiment evaluate --streaming` and `afw experiment scorecard`
(scratch outputs summarised in `AWARD_READINESS.md`); and a descriptive, **non-gated** check of the
network families: for each `net-*` run, does the IDS-only assessment path reach WATCH, and how
soon after the first attack alert. This is reported because the scorecard's D1 counts only sources
with an HTTP window (ATK01 has none in the SSH runs) and IDS-only evidence is observe-only by design
(M5), so D1 cannot be passed by those families as the harness is built. That is a finding for the
owner (a gate amendment must be predeclared before the next team runs), not a result.

## W4. Everything else

Report, not refactor. Audit list in `AWARD_READINESS.md`.
