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
| A1 | Live correction of a false positive (unseen user) | **FAIL** (challenger 74.5 % vs champion 100 %, needed at most 50 %) | `final-year-2026-11-21/ad1-report.json` | Both attempts of its stop rule are spent. A re-test needs a new design written first (owner). Offline analogue with a more varied profile (E1.1): HST flag rate 0.588 vs 0.939, also **FAIL** (`award-2026-12-07/e11-a1-analogue.json`) |
| A2 | Poisoning not worse | **PASS** | `final-year-2026-11-21/adaptation-experiment-ad2.json` | residual risk stays documented (4 or more colluding sources) |
| A3 | Governance gate evaluates and decides | **PASS as a governance check, no promotion**: the gate runs and refuses for a stated reason (`sensitive_invariance`). Two relaxations measured here **both fail** | `final-year-2026-11-21/gate-evaluation.txt`; `award-2026-12-07/e2-a3-options.json`; ADR-048 | Owner: accept ADR-048 (keep the gate) and, if a promotable challenger is wanted, a predeclared learner-constraint experiment (new attempt budget) |
| A4 | Restart safe | **PASS** (1182 before and after) | `final-year-2026-11-21/README.md` | nothing |
| D1 | Containment (brute force, SQL injection) | **PASS** (3 of 3 and 4 of 4 runs, all attackers contained) | `award-2026-12-07/baseline-v2-all-runs.json`, `final-year-2026-12-06/scorecard.json` | nothing |
| D2 | Speed (brute force, SQL injection) | **PASS** (median 2.0 to 5.2 s, limit 180 s) | same | nothing |
| D3 | No collateral harm | **FAIL** under the old config (2 of 2 legitimate users restricted in all 7 runs; success 0.46 / 0.555). **Offline fix (ADR-047) now holds on all 12 attack-bearing runs replayed under the deployed config**: 0 of 0 restricted, success 1.0 everywhere, including 3 brand-new runs (`atk-portscan-20261207-3`, `atk-sshguess-20261207-3`, `atk-contentdisc-20261207-3`) never evaluated under any configuration before | `award-2026-12-07/e12-behavior-observe-only-v2.json`; `replay-all-16-streaming.json`; ADR-047 | ADR-047 **accepted by the owner 2026-12-07 and deployed to CTRL01**. 9 of the 12 runs above were seen before (old config), so re-evaluating them is not independent proof by itself; the 3 new runs are a first independent confirmation point, but only for port scan / SSH guessing / content discovery. The predeclared 6-run `web-bruteforce-login` + `web-sqli-probe` series (`TEAM_RUN_CHECKLIST.md` §3) is still the formal confirmation for those two gated families — **not a pass for them until then** |
| D4 | Value over baselines (brute force + SQL injection pooled) | **PASS** (M2 1.00, M1 1.00, M0 0.00). Caveat: M2 equals M1 pooled over all 12 attack-bearing runs under the deployed config (recall 0.989, FPR 0.0, containment 1.0, latency 3.925 s, legit success 1.0, identical on every metric) — the ML arm shows no measured advantage over the statistical default, now confirmed on more families than before | `award-2026-12-07/baseline-v2-all-runs.json`; `replay-all-16-streaming.json` | nothing; state the caveat in the viva |
| D1 to D4 `net-portscan` | **PASS** (now 3 test runs exist; 2 of 3 produce an attack HTTP window, the `MIN_RUNS_PASSING` the scorecard needs): D1/D2 containment 1.0, latency 4.8 to 5.0 s; D3 0 restricted, success 1.0 | `award-2026-12-07/replay-all-16-streaming.json` + `.scorecard.json` | validation run only (team) |
| D1/D2 `net-ssh-guessing` | **FAIL, structural** (0 of 3 runs ever produce an HTTP window; FW01 drops :22 before the application, exactly as predicted) | same file; `docs/TEAM_RUN_CHECKLIST.md` §2.1 | cannot pass as the scorecard is built; see the N-gate substitute below |
| N1 to N3 `net-portscan`, `net-ssh-guessing` | **PASS** for both families, on real data (3 of 3 runs each, replayed offline through the live, frozen network-novelty calibration — never refit on this data) | `award-2026-12-07/net-records-3of3.json`, `net-scorecard-result.json`; `src/afw/ml/net_scorecard.py`; `engineering/NET_FAMILY_GATE_PROPOSAL.md` | validation run per family (team) |
| D5 | New family (`web-content-discovery`) | **BLOCKED, structural**: the fixed introduction run (`atk-contentdisc-20261126-1`, cannot be redone — it is the first run by the predeclared protocol) has only 4 confirmed windows of the family; `KnownThreatClassifier.fit()` needs at least 20 to train. 2 variants now exist (2026-12-06, 2026-12-07); that was never the blocker | `award-2026-12-07/d5-withheld-attempt-blocked.json`; `NEW_THREAT_EXPERIMENT.md` | Not fixable from existing data without lowering the 20-window floor (declined — would be moving a threshold after seeing this failure) or discarding the fixed introduction run (breaks the protocol). Owner decision needed if D5 is to be attempted differently |
| Holdouts | `low-and-slow-bruteforce`, `net-slow-scan` | **NOT_RUN** (never gated, evaluated once) | none | 3 + 2 runs, last (team) |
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
restriction by agreeing (ADR-047, proposed, not applied). More benign coverage helps but does not close
the gap on its own. The lab config now sets it (ADR-047 accepted); the code default is unchanged, and D3 is **not** claimed as met until fresh runs confirm it.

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
9. **D5's real blocker is a data-sufficiency floor, not a missing variant.** `KnownThreatClassifier.fit()` requires at least 20 confirmed windows of a withheld family from its introduction run; the fixed 2026-11-26 introduction run for `web-content-discovery` has only 4. This cannot be fixed by running more variants (2 now exist) or more test data — only by a new introduction run (which the predeclared protocol does not allow, since the first run is fixed) or a owner-approved change to the floor (not done here). Reported as a permanent limitation.

## 4. What only the team can do

`TEAM_RUN_CHECKLIST.md`: 1 validation run each for port scan and SSH guessing (their third test run is
now done, this session), 1 validation run for content discovery (its third test run is now done,
this session), 5 holdout runs, a 6-run confirmation series for D3 (`web-bruteforce-login` +
`web-sqli-probe`, still the only way to independently confirm ADR-047 for those two families), one
enforce-mode run per family, then gates G1 and G2. D5 needs an owner decision before it can be
attempted again (see finding 9 above); it is not on the team's run list. That is the whole remaining list.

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
