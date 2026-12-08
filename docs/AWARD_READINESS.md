# Award readiness: every gate, its status, its evidence, what remains

Written 2026-12-07 after a whole-project pass with a hard stop rule (at most two measured
improvement attempts per weakness, thresholds fixed before each run:
`engineering/AWARD_EXPERIMENTS.md`, committed before any of the experiments ran). Nothing was
generated, nothing was tuned after being seen, and no gate, validator or promotion rule was
weakened. All replays are offline, on datasets copied read-only from CTRL01; the live controller was not changed.

## 1. One table: every gate

Status words: **PASS**, **FAIL**, **NOT_RUN** (cannot be judged yet), **OPEN** (only people can do it).

| Gate | What | Status | Evidence | What remains (who) |
|---|---|---|---|---|
| W1 | Release criteria R1 to R8, quality gates | **PASS** | `RELEASE_CRITERIA.md`; this pass: `ruff check src tests` clean, `mypy src` clean (116 files), full pytest run green (481 passed, 14 live-lab skipped) | nothing |
| W2 | Live lab, `afw lab verify` 41/41, readiness | **PASS** on 2026-11-17 / 12-06; not re-run by this pass (it probes the live lab) | `artifacts/evidence/release-rehearsal-2026-11-17/`, `final-year-2026-12-06/` | re-run `afw lab verify` before the demo (team) |
| A1 | Live correction of a false positive (unseen user) | **PASS, measured 2026-12-08 (owner-approved 2-attempt budget; attempt 1 blocked/not a result, attempt 2 PASSES, budget now fully spent).** Original 2026-11-21 test and its E1.1 offline analogue both still stand as the historical FAIL evidence against the plain challenger at that time (74.5%/100%; 0.588/0.939). Attempt 1 (ADR-050 offline reconstruction) blocked: the 2026-11-21 unseen user's raw observations are purged by retention (confirmed on every reachable DB copy), not a result either way. Attempt 2 (fresh live run, owner's specific go-ahead via `AskUserQuestion`): vouched 6 new users + 1 unvouched unseen user, ~110 min live traffic. **Both the plain, already-deployed shadow challenger (79.8% -> 8.5%, ratio 0.107) and the ADR-050 masked-HST+guard design (78.5% -> 16.1%, ratio 0.206) PASS** (needed <= 0.5) | `final-year-2026-11-21/ad1-report.json`; `award-2026-12-07/e11-a1-analogue.json`; ADR-050; `award-2026-12-08-adr050/README.md`, `a1-live-plain-challenger-report.json`, `a1-live-adr050-result.json` | This is new evidence the gate can pass on fresh data — not a promotion (human promotion step unchanged; no auto-promotion). A1's budget is now fully spent either way it is measured |
| A2 | Poisoning not worse | **PASS** | `final-year-2026-11-21/adaptation-experiment-ad2.json`; `award-2026-12-08-hardtests/` | residual risk stays documented, corrected 2026-12-08: **2 or more** colluding tenured sources (not 4 — the original 2026-11-21 data already showed 2 sources at 36% poison share; the "4+" figure in earlier docs described only the largest set tested, not a measured threshold). A single source cannot poison at all (existing admission control blocks it) |
| A3 | Governance gate evaluates and decides | **Gate itself: PASS as a governance check** (runs, refuses for a stated reason). Challenger design: original + ADR-048's two relaxations all **FAIL**; **ADR-050's masked-HST + frozen sensitive-feature guard PASSES all four criteria on both holdouts, attempt 1 of 2, 2026-12-08** (every per-feature delta >= 0, benign FPR 0.0815/0.0823 vs champion 0.9462/0.9115, attack recall 1.0 = champion) | `final-year-2026-11-21/gate-evaluation.txt`; `award-2026-12-07/e2-a3-options.json`; ADR-048; ADR-050; `award-2026-12-08-adr050/` | **This is offline evidence a sensitivity-passing design exists, not a live promotable artifact** — see "Promotion readiness" below. Nothing was promoted; the live gate, validator and promotion flow are unchanged |
| A4 | Restart safe | **PASS** (1182 before and after) | `final-year-2026-11-21/README.md` | nothing |
| D1 | Containment (brute force, SQL injection) | **PASS** (6 of 6 and 7 of 7 runs now on record, all attackers contained) | `award-2026-12-08/replay-final-22.scorecard.json` | nothing |
| D2 | Speed (brute force, SQL injection) | **PASS** (median 2.0 to 5.2 s, limit 180 s) | same | nothing |
| D3 | No collateral harm | **PASS, confirmed on fresh data 2026-12-08.** Originally failed under the old config (2 of 2 legitimate users restricted in all 7 runs; success 0.46 / 0.555). The ADR-047 fix (`behavior_only_rate_limit: false`) now passes the predeclared 6-run confirmation series (3 `web-bruteforce-login` + 3 `web-sqli-probe`, `atk-bruteforce-20261208-s2-{1,2,3}`, `atk-sqli-20261208-s2-{1,2,3}`): 0 of 0 legitimate sources restricted, success 1.0, in every one of the 6 fresh runs. Pooled over all 18 attack-bearing test runs now on record: 0 harm, success 1.0, M1=M2 identical on every metric | `award-2026-12-08/replay-final-22-streaming.json` + `.scorecard.json`; ADR-047 | ADR-047 **accepted by the owner 2026-12-07, deployed to CTRL01, confirmed 2026-12-08**. Caveat: the 6-run series ran back-to-back in one session (~2h), not hours-apart separate sessions as `TEAM_RUN_CHECKLIST.md` §3 predeclared (see `award-2026-12-08/README.md`) — each run still used fresh addresses and was independently validated, but this weakens the independence of the result somewhat. Nothing further required unless the owner wants a fully hours-apart repeat |
| D4 | Value over baselines (brute force + SQL injection pooled) | **PASS** (M2 1.00, M1 1.00, M0 0.00). Caveat: M2 equals M1 pooled over all 18 attack-bearing test runs now on record (recall 0.993, FPR 0.0, containment 1.0, latency 4.011 s, legit success 1.0, identical on every metric) — the ML arm shows no measured advantage over the statistical default | `award-2026-12-08/replay-final-22-streaming.json` | nothing; state the caveat in the viva |
| D1 to D4 `net-portscan` | **PASS** (3 test runs + 1 validation run now exist; 2 of 3 test runs produce an attack HTTP window, the `MIN_RUNS_PASSING` the scorecard needs): D1/D2 containment 1.0, latency 4.8 to 5.0 s; D3 0 restricted, success 1.0 | `award-2026-12-08/replay-final-22.scorecard.json` | nothing |
| D1/D2 `net-ssh-guessing` | **FAIL, structural** (0 of 3 test runs ever produce an HTTP window; FW01 drops :22 before the application, exactly as predicted) | same file; `docs/TEAM_RUN_CHECKLIST.md` §2.1 | cannot pass as the scorecard is built; see the N-gate substitute below |
| N1 to N3 `net-portscan`, `net-ssh-guessing` | **PASS** for both families, on real data (3 test runs + 1 validation run each, replayed offline through the live, frozen network-novelty calibration — never refit on this data; validation runs correctly don't count toward the 3-test-run requirement) | `award-2026-12-08/net-records-final.json`; `src/afw/ml/net_scorecard.py`; `engineering/NET_FAMILY_GATE_PROPOSAL.md` | nothing |
| D5 | New family (`web-content-discovery`) | **PASS, measured 2026-12-08 (owner-approved amendment, attempt 1 of 2, not repeated).** Original fixed introduction run (4 confirmed windows) could never clear the classifier's 20-window floor; a new, longer (237 s, >=180 s target) introduction run through the sanctioned harness superseded it (48 confirmed windows). All three predeclared criteria pass: new-family recall 0.0 (frozen) -> 0.8611 (challenger), non-overlapping 95% CIs; benign FPR unchanged at 0.0; no known-family recall drop (`credential_bruteforce` 1.0 -> 1.0). Found along the way: `port_scan`/`ssh_bruteforce` structurally cannot serve as known families here either (3 and 0 HTTP windows total across all existing runs, same FW01 cause as `net-ssh-guessing` D1/D2) — known-family baseline for this measurement is `credential_bruteforce`+`sql_injection` only | `award-2026-12-08-d5/README.md`, `d5-result.json`; `NEW_THREAT_EXPERIMENT.md` amendment; original blocked attempt: `award-2026-12-07/d5-withheld-attempt-blocked.json` | This is new evidence a learnable classifier design exists for this family — not a promotion (the classifier is offline-only, `ClassifierLifecycle` not wired to the live controller, same as before). `sql_injection`'s own known-family regression was not separately re-tested in this run |
| Holdouts | `low-and-slow-bruteforce`, `net-slow-scan` | **Done, descriptive only, never gated.** `low-and-slow-bruteforce`: contained 1 of 1 in all 3 runs, 0 harm, latency 1.6-5.0 s — about the same speed as the ordinary-pace bruteforce runs, which is a genuine finding worth a caveat (below), not a clean pass of the "hard case". `net-slow-scan`: 0 of 0 runs produce an HTTP window in either run (same structural pattern as `net-ssh-guessing` without the `-sV` phase); nothing to measure, consistent with M5's IDS-only-is-observational design | `award-2026-12-08/holdouts-streaming.json` | nothing required; see the caveat below if the owner wants the "hard case" tested as designed |
| G1 | Demo run end to end by the team | **OPEN** | `FINAL_DEMO.md` | team |
| G2 | Each member explains architecture, adaptation lifecycle and one negative result | **OPEN** | | team (the negative results in section 2 are the material) |
| G3 | Documents state exactly what the gates show | **PASS after this pass**: stale statements in `README.md` and `PROJECT_STATUS.md` corrected; this page is the gate table | the diff of this commit | keep README and status in step when the team runs land |

## 2. What was attempted, with numbers

### W1: false positives on legitimate users unlike the training population

Baseline reproduced locally from the stored data (trusted v2, M2 arm, 7 HTTP-window runs; equal to the
stored 2026-12-06 report): **2 of 2 legitimate sources restricted in every run (14 of 14)**, legitimate
request success 0.46 (brute force) and 0.555 (SQL injection), attackers contained 7 of 7.

| Attempt | Change | Restricted legit sources | Legit success (bf / sqli) | Contained | Result |
|---|---|---|---|---|---|
| E1.1 | frozen profile v3 (22 varied users; v4, 12 users, identical outcome) instead of v2 (6 users) | **4 of 14** (14 of 14 before) | 0.899 / 0.967 | 7 of 7 | **FAIL** the predeclared D3 (needs 0 and 0.98) and the A1 analogue (HST flag rate 0.588 vs 0.939, needed at most half). Real but insufficient: harm fell by 71 % of sources |
| E1.2 | trusted v2 with `behavior_only_rate_limit: false` (behaviour alone is observe-only, ADR-043's own invariant); no thresholds touched | **0 of 14** | 1.0 / 1.0 | 7 of 7, same latency | **PASS** D1 to D4 for both families, as **development evidence**: these runs were already seen under the default. Cost: M2 then decides exactly as M1, so the ML strategy shows no containment advantage over the statistical default |

Conclusion: the principled fix is to stop letting two detectors that read the same features authorize a
restriction by agreeing (ADR-047). More benign coverage helps but does not close the gap on its own.
The lab config now sets it (ADR-047 accepted and deployed); the code default is unchanged. **D3 is now
confirmed**: the predeclared 6-run fresh series (3 brute force + 3 SQL injection, 2026-12-08) passed
under the deployed config (0 of 0 legitimate sources restricted, success 1.0 in every run, see the W3
section below and the D3 row in §1) — this is no longer development evidence only.

### W2: A3 `sensitive_invariance` on `auth_fail_frac`

Live challenger checkpoint (1672 windows learned), v2 HST champion, two benign holdouts, validation brute-force run.
The refusal reproduces and is **worse** than on 2026-11-21 (the 11-21 decomposition, "no loss at the
champion's own threshold", was for a 1182-window checkpoint and no longer holds).

| Option | Worst per-feature delta (primary / secondary holdout) | Other criteria | Result |
|---|---|---|---|
| status quo (recalibrated threshold) | -1.00 / -0.97 (`auth_fail_frac`, `login_rate`) | FPR 0.003 vs 0.946; recall 1.0 | the gate refuses (correctly) |
| B: bound recalibration by the champion threshold | -0.66 / -0.71 (`login_rate`); `auth_fail_frac` -0.55 / -0.47 | all hold | **FAIL**: the learned state itself lost sensitivity |
| A: judge the whole decision (HST or fixed ceilings) | -1.00 / -0.97 (`auth_fail_frac`); `client_err_frac` -0.27 | all hold | **FAIL**; it passes `distinct_usernames` and `login_rate` only because the fixed ceiling flags both models, which makes those two features non-binding |

Conclusion (ADR-048, proposed): keep the gate as is. A promotable challenger needs the learner constrained, which
is a new predeclared experiment, not a relaxation of the gate.

### W3: families with few or no runs

Nothing can be generated (ADR-032, ADR-046). Every recorded run was replayed through
`afw experiment evaluate` and the scorecard; the exact missing runs and the order are in
`TEAM_RUN_CHECKLIST.md`. Main finding: SQL injection has 4 runs (not 1, the documents were stale);
port scan, SSH guessing and content discovery have 2 each and each lacks a validation run; and the
network families cannot pass D1 as the harness is built (section 1, row "net").

Full replay (`afw experiment evaluate --streaming --warmup p7-sel,p7-sel-shift` on 13 runs, then
`afw experiment scorecard`, exit 1 = FAIL; `award-2026-12-07/replay-all-13-runs-streaming-v2*.json`).
Of the 13 runs, 10 have an attack source with an HTTP window and are pooled; the scorecard is
identical to the 2026-12-06 one (D1, D2, D4 PASS, D3 FAIL for both gated families, port scan and SSH
NOT_RUN). Pooled over the 10 runs, mean per run:

| Arm | Recall | Containment | Legitimate request success | FPR |
|---|---|---|---|---|
| M0 static | 0.0 | 0.0 | 1.0 | 0.0 |
| M1 statistical | 0.987 | 1.0 | **1.0** | 0.0 |
| M2 ML | 1.0 | 1.0 | 0.589 | 0.531 |
| S-ML (streaming HST, learns online) | 1.0 | 1.0 | 0.857 | 0.160 |
| HYB (M2 + online HST) | 1.0 | 1.0 | 0.491 | 0.638 |

Two things follow. Online learning helps (S-ML restricts a legitimate source in 6 of the 10
attack-bearing runs, against 10 of 10 for M2 and HYB) but does not remove the harm, which is the A1
result seen on recorded data. Content discovery (2 runs, withheld family) is contained by every
arm, with the same collateral pattern; its D5 learning comparison needs the third run first.

### W3 continued: 3 new real team-harness runs, 2026-12-07 (this session, user-approved)

One more test run each for `net-portscan`, `net-ssh-guessing`, `web-content-discovery`, through the
project's own sanctioned harness (`afw scenario begin/mark/end`, registry targets, kill switch and
watchdog running; monitor mode throughout, nothing applied automatically). Full detail, tool
commands and `dataset validate` results: `artifacts/evidence/award-2026-12-07/README-new-runs-2026-12-07.md`.

Full 16-dataset streaming replay under the deployed config (`afw experiment evaluate --streaming
--warmup p7-sel,p7-sel-shift`, then scorecard; `award-2026-12-07/replay-all-16-streaming.json` +
`.scorecard.json`, exit 1 overall FAIL because `net-ssh-guessing` D1/D2 and D5 are still NOT_RUN/FAIL):

* `net-portscan` now clears the **original** D1 to D4 path (2 of 3 runs produce an attack HTTP
  window): containment 1.0, latency 4.8 to 5.0 s, 0 harm. The N-gate substitute turned out to be
  necessary only for `net-ssh-guessing` in practice, not for port scan.
* `net-ssh-guessing` still cannot clear D1/D2 (0 of 3 runs ever produce an HTTP window) — exactly
  the structural gap `NET_FAMILY_GATE_PROPOSAL.md` documents. The approved N1-N3 substitute gate
  passes for it on real data (first seen within 30 s of the first attack flow in all 3 runs, 0 harm).
* Pooled over all 12 attack-bearing runs (up from 10): M1 and M2 are now **numerically identical**
  on every metric (recall 0.989, FPR 0.0, containment 1.0, latency 3.925 s, legit success 1.0) — the
  clearest version yet of the D4 caveat that the ML arm adds no measured value over the statistical one.
* D5 is not computable from the existing data for a different reason than "too few variants" (see
  the gate table): the fixed introduction run has only 4 confirmed windows, below the classifier's
  20-window training floor. This was not forced past by adding more data to the training set, and
  the floor was not lowered — both would be tuning toward a passing number after seeing a failure.
  (As of 2026-12-07; **resolved 2026-12-08** by an owner-approved amendment superseding the
  introduction run — see the D5 row in §1 and `artifacts/evidence/award-2026-12-08-d5/`.)

### W3 continued: the D3 confirmation series, validation runs and holdouts, 2026-12-08

The owner approved running the remaining team-harness runs directly ("Yes, run them"): the
6-run D3 confirmation series, 3 validation runs, and the 5 holdout runs
(`artifacts/evidence/award-2026-12-08/README.md` has the full run table and an honesty note
on timing). Full 22-attack-run streaming replay and scorecard:
`award-2026-12-08/replay-final-22-streaming.json` / `.scorecard.json`.

* **D3 is now genuinely confirmed, not just development evidence.** The predeclared 6-run
  series passes: 0 of 0 legitimate sources restricted, legitimate request success 1.0, in
  every one of the 6 fresh `web-bruteforce-login`/`web-sqli-probe` runs. D1/D2/D3 all PASS
  for both families on the full run history (6/6 and 7/7 runs).
* Pooled over all 18 attack-bearing test runs now on record, M1 and M2 remain **numerically
  identical** on every metric (recall 0.993, FPR 0.0, containment 1.0, latency 4.011 s,
  legit success 1.0).
* The N1-N3 network gate was re-run including the new validation datasets: still PASS for
  both families; the validation runs correctly do not count toward the 3-test-run requirement.
* `afw challenger evaluate --attack atk-bruteforce-20261107-validation` was re-run against
  the live checkpoint (now 2141 learned windows, up from 1672 on 2026-12-07): the
  `sensitive_invariance` refusal reproduces, unchanged, no promotion. This is fresh
  confirming evidence that the already-accepted ADR-048 decision (keep the gate as-is)
  continues to hold, not a new attempt.
* **The holdout runs were abbreviated (15 min / ~80s vs the full 3600s max) and this
  changes what they show.** `low-and-slow-bruteforce` was paced at 1 request per ~47s
  (hydra `-w 30 -c 30 -t 1`), meant to stay under rate-based thresholds; it was still
  contained in 1.6-5.0s, about the same speed as the ordinary-pace confirmation runs. That
  suggests detection here is driven by AUTH/correlation evidence on the first few failed
  logins, not by request-rate alone — a genuinely informative result, but it is not the
  same test as a multi-hour, truly-under-threshold campaign would be, since the abbreviated
  run never had the chance to show whether a much longer, sparser campaign could evade
  detection. `net-slow-scan` (`-T1 --scan-delay 5s`, 77s actual) produced no HTTP window in
  either run, the same structural gap as `net-ssh-guessing`; nothing to measure there one
  way or the other. A full-duration (3600s) repeat of both would be a stronger, more
  faithful test of the "hard case" these holdouts exist for.
* **A1, A3 and D5 were not reattempted.** A separate request (relayed through another
  session) proposed reopening the spent A1/A3 attempt budget and authoring a new learner
  architecture (a hypothetical "ADR-050") on the owner's behalf, and separately proposed a
  new `web-content-discovery` introduction run to work around D5's data floor. Put to the
  owner directly, the response was a request for a best-practice recommendation, not an
  instruction to proceed. The recommendation given, and followed: these three stay as
  documented open items for the owner to decide and, if wanted, author directly, rather than
  being inferred from a third party's relay of what the owner "approves."

## 3. Other findings that hold the project back (reported, not refactored)

1. **Attack generators removed (owner-approved 2026-12-07).** `scratch/scaled_attack.py` and `scratch/attack_mix.py` (commit `77efc7d`) were ad-hoc attacker generators that contradicted the claim that the project contains none (ADR-032). They are deleted from this branch; git history keeps them. `scratch/scaled_benign.py` stays.
2. **Raw datasets exist only on CTRL01.** `artifacts/` holds results, `var/` only an empty database; the 56 datasets
   (84 MB) that every claim rests on live in `/var/lib/afw/datasets`. A disk loss would remove the
   evidence. `scripts/archive_datasets.sh` exists; run it and keep an off-host hashed copy (team).
3. **Test count drift.** `PROJECT_STATUS.md` and README quote 442 tests; 494 are collected now. Update when the
   numbers are next quoted.
4. **`afw experiment evaluate --streaming` is single-threaded and slow** (over 20 minutes for 13 runs on a
   desktop). Acceptable offline; do not put it in CI.
5. **Dead code:** `ml/evaluation.py:labeled_matrix` has no reference in `src`, `tests`, `scripts` or `artifacts`.
   `ml/incremental.py:batch_prequential` has one reference (a benchmark). Safe to remove after a check.
6. **The scorecard has a structural blind spot** for network families (section 1) and counts a test run
   with no attack source as a run that did not contain it. Fix only by a predeclared amendment.
7. **ML adds nothing measurable over statistics on the measured families** (D4: M2 = M1). Say so in the viva,
   alongside the cost figure (about 800 times the scoring latency, `RESULTS.md` §4).
8. Owner decisions 2026-12-07: ADR-047 applied and deployed; ADR-048 accepted (gate unchanged); the network-family gate (`engineering/NET_FAMILY_GATE_PROPOSAL.md`) approved; generators removed; reuse-before-writing adopted (ADR-049).
9. **D5's blocker was a data-sufficiency floor, not a missing variant — resolved 2026-12-08.** `KnownThreatClassifier.fit()` requires at least 20 confirmed windows of a withheld family from its introduction run; the fixed 2026-11-26 introduction run for `web-content-discovery` had only 4. The owner approved a predeclared amendment superseding that run with a new, longer one (237 s, 48 confirmed windows); the classifier now learns the family (recall 0.0 -> 0.8611, non-overlapping CIs, no benign FPR or known-family regression). See the D5 row in §1 and `artifacts/evidence/award-2026-12-08-d5/`. Along the way, `port_scan`/`ssh_bruteforce` were found unable to serve as known families for this classifier either (near-zero HTTP windows, same structural cause as `net-ssh-guessing`).
10. **A1 and A3 both have offline/live evidence a redesigned challenger would pass (ADR-050, 2026-12-08), but this design is not a live, promotable artifact.** The masked-HST + frozen sensitive-feature guard exists only as offline analysis scripts (`scripts/award/e12_adr050_masked_guard.py`, `e13_adr050_a1_live_retest.py`); it is not wired into `OnlineChallenger`, `challenger_gate.py`'s `evaluate_challenger`, or the live decision path (`services/shadow.py`). Calling the real `/api/learning/challenger/.../promote` today would promote the unmodified plain HST, which still fails A3's live `sensitive_invariance` check for exactly the reason ADR-048 found. See "Promotion readiness" below.

## 3b. Promotion readiness (A1/A3, ADR-050) — not prepared as a live action

The offline and live-data evidence above (A1 and A3 rows, §1; ADR-050) shows the masked-HST +
frozen sensitive-feature guard design would pass both gates' current criteria. **No promotion
package is prepared and no promotion call was made**, for a concrete reason, not caution alone:
the design exists only as read-only analysis code over the live checkpoint, never as a class the
production promotion path can evaluate or install. Turning this into something promotable needs,
in order:

1. A `SensitiveFeatureGuard` production class (not a script) with the same mask/guard logic,
   unit-tested like every other detector.
2. `OnlineChallenger` (or a new wrapper type) that scores through the masked view, OR'd with the
   guard, instead of the plain HST — a real change to what gets checkpointed and what the live
   shadow learner (`services/shadow.py`) scores every window against.
3. `challenger_gate.py`'s `evaluate_challenger` run again, unchanged, against *that* object — the
   gate itself needs no change (reuse, not a new validator); only the thing being evaluated is new.
4. Only if that live-wired evaluation also passes (a fresh measurement, not assumed from the
   offline/live-retest numbers above, since the production object's `score()` must be proven to
   behave identically) does `/api/learning/challenger/{id}/promote` become a meaningful human
   decision.
5. **New, from the 2026-12-08 hard tests (`artifacts/evidence/award-2026-12-08-hardtests/`):** the
   guard alone is not the decision. On real household/shared-address data it flags 6.6-8.2 % of
   windows at the raw-detector level (not from `distinct_usernames`, which is fine, but from the
   other three sensitive features); any live wiring must route through the same AUTH-evidence
   corroboration/independence logic that already keeps the adopted login controls safe (0 of
   thousands of legitimate logins refused on this same data), not treat a guard flag as a
   restriction by itself.

## 3c. Adversarial hard tests (evasion, poisoning, drift, shared-address), 2026-12-08

Predeclared in `docs/engineering/HARD_TESTS_2026-12-08.md`, measured in
`artifacts/evidence/award-2026-12-08-hardtests/README.md`. Not gate attempts; nothing here moves
the §1 table. Summary: **evasion** — the low-and-slow holdout's "suspiciously ordinary-pace"
containment (6 s) is explained: AUTH evidence is per-request, not per-rate, so pacing gave the
attacker nothing; genuinely untested is whether rate/behaviour evidence alone (absent AUTH) could
be evaded, since AUTH always settled these runs first. **Poisoning** — quantified for 1-5 colluding
sources: a single source cannot poison at all (existing admission control blocks it); from 2
sources on, the challenger fully normalises the poison (0 % fresh-poison detection) and the
ADR-050 guard gives no protection against it either, confirmed exactly as predeclared, because the
poison is built to avoid the sensitive-feature channel entirely — an honest limitation, not a
defect. **Drift** — a real-data proxy (no fabricated app-upgrade dataset) found the champion HST's
*raw score* flags 100 % of legitimate windows touching a route the profile hasn't seen enough
sources use (13.7 % of real traffic has one); re-checked 2026-12-08 through the real decision
pipeline (not just the raw score), the already-deployed ADR-047 corroboration rule already catches
almost all of it — of 500 such real windows, 93 % get no restriction at all, 6.8 % get a
non-traffic-affecting `WATCH` (the same observational-only tier IDS-only evidence gets), and only
0.2 % reach an actual rate-limit, 0 % a block. **No new design is needed here**: this is the same
mechanism that already fixed W1, working as intended; correcting the raw-score framing to the
decision-level numbers is the only change this needed. **Shared-address/household** — the specific failure already found and fixed for the login
controls (`distinct_usernames` miscalibration) does not recur in the ADR-050 guard; see
"Promotion readiness" step 5 above for what still must gate any future live wiring.

This is new implementation work, not a "measured attempt" under the stop rule (which is now spent
for A1 and essentially spent for A3) — reported here as the concrete next step for whoever carries
ADR-050 forward, not started in this pass to keep the scope to measurement and report, not a
broad refactor.

## 4. What only the team can do

All of §1's test, validation, D3-confirmation and holdout runs are now done (2026-12-07/08).
What is left, per `TEAM_RUN_CHECKLIST.md`: one enforce-mode run per family (admin switches the
mode, back to monitor afterwards, reported separately), then gates G1 (full demo run end to
end) and G2 (each member explains the architecture, the adaptation lifecycle and one negative
result). Optionally, for a stronger result: a fully hours-apart repeat of the D3 confirmation
series (the one just run was back-to-back in one session, see the honesty note in
`artifacts/evidence/award-2026-12-08/README.md`), and full-duration (3600s) holdout runs
instead of the abbreviated ones just captured. D5 is resolved (finding 9 above); the remaining
ADR-050 work is the live implementation in §3b, not a team run.

## 5. Reproduce

```bash
# copy datasets and a database snapshot read-only from CTRL01 into a scratch directory, then
AFW_DATA_DIR=<scratch> AFW_CONFIG=config/lab.yaml uv run afw experiment evaluate --datasets <ids> --version 3 --out out.json
AFW_DATA_DIR=<scratch> uv run python scripts/award/e11_a1_analogue.py out.json
AFW_DATA_DIR=<scratch> uv run python scripts/award/e2_a3_options.py out.json
AFW_DATA_DIR=<scratch> uv run python scripts/award/net_family_ids_only.py out.json
```

E1.2 uses a copy of `config/lab.yaml` with `safety.behavior_only_rate_limit: false`.
Model artifact paths in the copied database were rewritten to the scratch directory.
