# Validation matrix

Each acceptance-gate criterion of the engineering directive is mapped to the tests and
evidence that support it. Status words:

* **MET**: evidence exists.
* **PARTIAL**: some evidence exists; the gap is named.
* **NOT MET**: the criterion fails on the evidence available.
* **BLOCKED-EXT**: needs something only the team can supply.

Gate definitions are unchanged from the directive. Evidence paths are relative to
`artifacts/evidence/`. Dated regression runs (2026-10-28; 2026-10-29 additions in the N-series table):

* unit/integration: 218 passed, 14 skipped (skips: live-lab tests without `AFW_LAB=1`);
* live lab: `AFW_LAB=1 pytest tests/lab` 14/14 and isolation 37/37 after the P5 changes
  (IDS mTLS, HTTPS API, real-country enforcement) on 2026-10-28 09:52Z
  (`p1-2026-10-28/p5-final-regression-2.txt`; earlier: `p5-final-regression.txt`,
  `m9-2026-10-27/`).
* after the FW01 IDS heartbeat (ADR-037), finished 2026-10-28 11:28Z: lab tests 14/14 again
  (`p1-2026-10-28/p5-ids-heartbeat-lab-regression.txt`).
* after RELP (ADR-038), 2026-10-28 ~12:10Z: isolation 41/41 (4 new 5516 checks), lab tests
  14/14; dead-session loss 0/150 vs 105/150 before (`p1-2026-10-28/p5-relp*.txt`).

## Gate A: Infrastructure

| Criterion | Tests / procedure | Evidence | Status |
|---|---|---|---|
| Reproducible network deployment | `afw lab build/start/provision-fw/provision-ids/deploy` (idempotent; second run `changed=0`) | `cold-restart-2026-10-18.md`, `m5-2026-10-27/deploy-*.txt`, `m8-2026-10-27/deploy-ctrl01.txt` | MET |
| Validated zone separation | `afw lab verify` (37 reachability checks, both directions, incl. DB tier and plaintext-port checks) | `m9-2026-10-27/lab-verify.txt` | MET |
| Application/database connectivity | Functional round trip USR01 → WAF → APP → DB | `dbtier-2026-10-21.md` | MET |
| Consistent node inventory and configuration | Topology as code (`lab/gns3/topology.yaml`), `afw lab status`, `COMPONENT_INVENTORY.md` | `phase0-2026-10-27/lab-start.txt` | MET |

## Gate B: Detection

| Criterion | Tests / procedure | Evidence | Status |
|---|---|---|---|
| Real telemetry from multiple sensor types | WAF access + audit, app events (mTLS), Suricata IDS (FW01); `test_telemetry*.py`, `test_provenance.py` | `m2-2026-10-27/live-provenance.txt`, `m5-2026-10-27/live-envelope.txt` | MET |
| Demonstrated live inference | Live controller scoring real windows; IDS-only view live | `real-benign-baseline-2026-10-17.md`, `m2-2026-10-27/live-shadow-final.txt` | MET |
| Reproducible labelled attack evaluation | M6 harness (`test_scenario_harness.py`, 14 tests); `afw dataset validate` (`test_dataset_validation.py`); `afw experiment evaluate [--streaming]` with IDS alerts replayed | Since 2026-11-21: `web-bruteforce-login` (3 runs) and `web-sqli-probe` (4 runs, as of 2026-12-06) scored against D1-D4 (`docs/FINAL_YEAR_PLAN.md` §5, `artifacts/evidence/final-year-2026-11-21/`, `artifacts/evidence/final-year-2026-12-06/`); since 2026-12-08: port scan passes D1-D4, `net-ssh-guessing` fails D1/D2 (N1-N3 substitute passes), content discovery D5 passes offline (`award-2026-12-08/`, `award-2026-12-08-d5/`) | PARTIAL: scripted lab scenarios only; SSH guessing fails D1/D2; holdouts abbreviated |
| Correct false-positive and false-negative measurements | P1 predeclared protocol: FP per tumbling window (CIs over users), per user and per request (each counted once), on unseen users, a later period and workload shifts (`afw experiment benign-generalization`, `test_benign_generalization.py`); FN requires attack runs | `p1-2026-10-28/p1-eval.json`; attack side: `award-2026-12-08/replay-final-22-streaming.json` | PARTIAL: FP measured with real denominators (v2: 13/16 unseen users restricted; v3 candidate: 0/16, but fails the sensitivity criterion); recall measured on scripted lab scenarios only |

## Gate C: Genuine adaptation

| Criterion | Tests / procedure | Evidence | Status |
|---|---|---|---|
| Challenger learns incrementally from eligible new traffic | `test_online_learning.py`; `afw experiment online-replay` on real recorded runs | `m2-2026-10-27/m2-replay-*.json` (227 learned, 1 pivot) | PARTIAL: shown on real recorded traffic in replay. **Live, 0 windows learned** (all new sources tainted by champion proposals, fail-closed) |
| Drift and adaptation distinguishable and observable | Drift reports vs model lineage; dashboard panels | `dashboard-live-2026-10-20.md`, `m8-2026-10-27/dashboard-panels.txt` | MET |
| Model state genuinely changes | Pivot detected, mean absolute score change 0.18 | `m2-2026-10-27/m2-replay-drift-relaxed.json` | MET (replay) |
| Candidate promotion follows documented validation | `test_challenger_lifecycle.py` (20 tests, mutation-checked); live gate refusals (409) | `m3-2026-10-27/live-gate-refusals.txt`, `m3-2026-10-27/mutation-check.txt` | MET |
| Distribution-shift experiment shows an actual benefit | M4 scenario A on real drift: HST holdout FPR 0.650 → 0.031 (calibrated) | `m3-2026-10-27/m4-adaptation.json` | PARTIAL: benefit shown offline for the HST arm only; IF and robust stats unchanged; gate fails, so no live promotion |
| No silent sensitivity loss | Matched-window, per-feature `sensitive_invariance` (ADR-034) with a regression benchmark of deliberately desensitized challengers; cross-profile matched probes in P1 | `p1-2026-10-28/p2-mutation-check.txt` (6/6), `m4-adaptation-p2-gate.json`, `p1-eval.json` | MET: the M4 challenger and the v3 candidate both show measured losses and neither is promoted |
| Poisoning and regressions do not silently corrupt the trusted model | M4 scenarios B and C; `test_benign_drift_cannot_vouch_for_poison_sharing_a_driver_name` | `m4-adaptation.json` (0/180 poison learned after fix), `m4-adaptation-v1-name-corroboration.json` (140/180 before) | MET, with a documented residual (2 or more colluding sources can poison the shadow learner, `award-2026-12-08-hardtests/README.md`) |
| Rejected candidates and rollback demonstrated | Gate failure, probation auto-rollback (M4 C, unit tests); fault injection at every status write of promotion and rollback (ADR-040, `test_profile_switch.py` 9 tests, 5 lifecycle tests); real-process validation on a copy of CTRL01's data: process killed after each of the 8 writes of a profile rollback, corrupt active and target artifacts | `m4-adaptation.json` (rollback after 100 windows); `p6-2026-10-28/reliability/switch-validation.txt` | MET (replay, unit and real processes on copied data). Two defects found by the real-process run and fixed: corrupt active artifact crashed the controller's model load (start-up crash loop), corrupt target artifact was trusted by a switch. No live promotion has been performed (human authorization required) |

## Gate D: Enforcement

| Criterion | Tests / procedure | Evidence | Status |
|---|---|---|---|
| Real firewall/WAF actions | `tests/lab/test_enforcement_lab.py` (OPNsense alias, WAF deny, rate limit) | `m9-2026-10-27/pytest-lab.txt` | MET |
| Verified containment and policy state | Read-back + probe verification before `enforced` | same; `real-benign-baseline-2026-10-17.md` | MET |
| Expiry, revocation, rollback, crash recovery | Lab tests (revoke); restart restore 5 s; FW watchdog flush 106 s; cold restart | `cold-restart-2026-10-18.md`, `docs/archive/IMPLEMENTATION_STATUS.md` (restart restore 5 s, watchdog flush 106 s) | MET |
| Mandatory protected-infrastructure restrictions | `test_policy.py`; lab safety tests; MCP refusal | `m9-2026-10-27/pytest-lab.txt` | MET |
| Directional real-country enforcement (P5) | `test_geo_enforcement.py` (21, 9/9 mutants); `tests/lab/test_geo_enforcement_lab.py`; watchdog fail-safe run | `p1-2026-10-28/p5-geo-*.txt` | MET for outbound (read-back + egress probe + independent connects); inbound read-back only (no real-country traffic reaches the lab) |

## Gate E: Independent value

| Criterion | Tests / procedure | Evidence | Status |
|---|---|---|---|
| Fair comparisons against static rules and non-adaptive ML | M0/M1/M2 plus streaming-ML and hybrid arms through the identical pipeline (`test_experiments.py`); predeclared four-way protocol (runbook §4.1) | `real-benign-baseline-2026-10-17.md` (benign only); attack-side: `artifacts/evidence/final-year-2026-12-06/` (brute force + SQLi, 8 runs pooled) | PARTIAL: benign-only comparison MET; later replay of all runs: M1 = M2 on every metric (`award-2026-12-08/replay-final-22-streaming.json`) |
| Quantified incremental benefit where demonstrated | `afw experiment evaluate` with run-level CIs; `afw experiment scorecard` D4 | D4 pooled over brute force + SQLi (8 runs): M2 recall 1.0 / containment 1.0 vs M0 0.0 vs M1 (statistical) 1.0/1.0 — **PASS**, but note M2 does not exceed M1 on these runs; the measured gap is over the static baseline (M0), not over the statistical arm (`docs/FINAL_YEAR_PLAN.md` §5) | PARTIAL: PASS for brute force + SQLi pooled, over static only; no ML value over statistical (`award-2026-12-08/replay-final-22.scorecard.json`) |
| Honest documentation where adaptation does not help | RESULTS §3 (champion FPR under a workload shift, corrected), M4 caveats | `RESULTS.md`, `engineering/M4_ADAPTATION_EXPERIMENTS.md` | MET |

## Gate F: Security and operations

| Criterion | Tests / procedure | Evidence | Status |
|---|---|---|---|
| Authenticated and constrained MCP | `tests/lab/test_mcp_lab.py`; channel-scoped tokens; no shell, no promotion tool | `m9-2026-10-27/pytest-lab.txt` | MET |
| Auditable operations | Audit log for policies, promotions, rollbacks, mode, feedback | API `/api/audit`; dashboard | MET |
| Secure API and deployment | Role tokens; MGMT-only API; mTLS for all sensors incl. FW01 IDS (ADR-035, no plaintext listener); host nftables default-deny | `test_api.py`, `test_telemetry_v2.py`, `test_pki.py`, `tests/lab/test_api_tls_lab.py`, `p1-2026-10-28/p5-ids-mtls.txt`, `p5-api-tls.txt` | MET: API HTTPS-only with lab-CA certificate (ADR-023 revised); all sensors mTLS |
| Accurate operator dashboard | Live headless render, no console errors; panels read the API only | `m8-2026-10-27/dashboard-panels.txt` | MET |
| Tested recovery mechanisms | Cold restart; controller restart; sensor reconnect and staleness (incl. FW01 IDS feed, ADR-037); controller SIGKILL during traffic (RELP, ADR-038); Suricata frozen with SIGSTOP (ADR-041) | `cold-restart-2026-10-18.md`, `m5-2026-10-27/reconnect.txt`, `heartbeat-liveness.txt`, `p1-2026-10-28/p5-ids-heartbeat.txt`, `p6-2026-10-28/reliability/relp-crash-run{1,2,3}.txt`, `ids-stall-run1.txt`, `ids-stall-run2-after-fix.txt` | MET, with bounds: RELP crash loss 0 of 6,851 WAF-logged requests in 3 kills (does not prove the acknowledged-but-unprocessed window can never lose a line); IDS stall was **not detected** before ADR-041 (heartbeat fresh for 240 s of frozen engine), detected at +152 s after; a hang without a stop was not reproduced |

## Gate G: Academic defensibility

| Criterion | Where | Status |
|---|---|---|
| Clear research question and contribution | `AI_RESEARCH.md` §1–2 | MET |
| Sound methodology and unbiased evaluation | `EXPERIMENTS.md`; leakage controls in code; run-level CIs; synthetic refusal | MET for the benign/adaptation half; attack half measured on scripted lab scenarios (`docs/AWARD_READINESS.md` §1); SSH guessing fails D1/D2 |
| Reproducible results | Commands, dataset ids, timestamps and versions in each evidence file | PARTIAL: datasets live on CTRL01 `/var/lib/afw/datasets` (not in Git) |
| Detailed limitations | `SECURITY_AND_LIMITATIONS.md`, `THREAT_MODEL.md`, per-milestone docs | MET |
| Professional documentation | The 13 deliverables (this directory) | MET |
| Team can run and explain the system independently | `FINAL_DEMO.md`, `OPERATOR_GUIDE.md` | BLOCKED-EXT: only the team can demonstrate this |

## Network-wide directive gates (N-series, 2026-10-28)

| Gate | Criterion | Tests / procedure | Evidence | Status |
|---|---|---|---|---|
| Network visibility | Flow/DNS/TLS/SSH metadata from FW01 stored as versioned events, dedup, bounded; residual features; coverage limits documented | `test_network_events.py`, `test_network_features.py`; ADR-042 | Live 2026-10-28: ~1,600 events/min under 36 users, 0 drops (`n1-2026-10-28/load-under-traffic.txt`); ATTACK and USERS segments only; DMZ/APP/DB Suricata expansion assessed and not enabled; pf blocks of protected sources in shadow, seen end to end (`engineering/SENSOR_EXPANSION_DECISION.md`, `sensor-expansion-2026-10-29/pf-blocks-live-verify.txt`) | PARTIAL (segment coverage; no attack traffic seen yet) |
| Known-threat learning | Supervised family classifier, run-grouped splits, abstention, CIs; batch RF baseline plus incremental river ARF/HAT with verified delayed labels, predict-before-learn, LabelGuard, rehearsal, checkpoints, lifecycle (gate, approval, probation, rollback; never enforcing) | `test_supervised.py`, `test_incremental.py` (SYNTHETIC) | `item3-2026-10-29/incremental-benchmark-synthetic.json` (SYNTHETIC: incremental not clearly better than periodic RF refit); one offline new-family run `award-2026-12-08-d5/d5-result.json` | PARTIAL (offline only, not wired live) |
| Novelty | Withheld-family protocol; network novelty with fixed ceilings that calibration cannot raise; FP on unseen legitimate users with varied non-web traffic (NV1, then NV2, predeclared) | `withheld_family()`; `test_network_detector.py`; `nv1_eval.py`, `nv2_eval.py` | NV1 2026-10-29: test 0.0678 [0.0088, 0.1575], 1 user strong (failed). **NV2 2026-10-29 (fresh unseen users, frozen calibration `c311aeeb`): one-shot test 0.0059 [0.0016, 0.0115], 0 users strong** (`nv2-2026-10-29/test/nv2-test.json`); one lab population, generator-modelled habits; no team attack runs | **MET** (benign FP, this population). Attack side: N1-N3 pass for `net-portscan` and `net-ssh-guessing`, offline replay of scripted runs (`award-2026-12-08/net-records-final.json`); nothing broader |
| Offline recorded-attack detection (external, separate gate) | RF + incremental ARF + novelty on real recorded brute force via our feature pipeline; labelled by attacker IP | `offline-cic-2026-10-29/cic_offline_eval.py` | CIC-IDS2017 Tuesday: RF recall 0.846 @ 0 FPR; ARF prequential 0.775; held-out FTP→SSH 0.992 (`offline-cic-2026-10-29/cic-offline-results.json`); domain adaptation needed for lab | **MET (offline only)**; never advances the live GNS3 gate (`engineering/GATE_STATES.md`) |
| Self-learning (§8) | Frozen vs challenger after one confirmed run, measured on later independent runs | `learn_new_family()`; `docs/NEW_THREAT_EXPERIMENT.md` | `award-2026-12-08-d5/d5-result.json`: new-family recall 0.0 -> 0.8611 (offline, one run); no live promotion path for the classifier | PARTIAL (offline only) |
| Safe adaptation | Labels only from manifests or human feedback; poisoning-bounded learning | ADR-028/030/034/040 (HTTP path); ADR-042 ceilings | M4 poisoning experiment | PARTIAL |
| Enforcement states | Explicit response states; shared address never auto-blocked | `test_response_states.py`; ADR-043 | Deployed 2026-10-28; not yet triggered live | PARTIAL (no live trigger) |
| AUTH protection without legitimate friction (A3) | Account-aware streaks, AUTH-only view, login-route throttle → deny → repeat deny; shared-address deny needs a human; predeclared B1–B4 + SYNTHETIC attack resistance | `test_auth_controls.py`, `test_waf_helper_login.py`, `test_a3_resistance.py`; ADR-044 | `a3-2026-10-29/select/a3-select.json`: S eligible, 0/1 837 legitimate logins refused, AR1–AR4 pass (SYNTHETIC); frozen `39b0c3b`; **final (Phase E, once) FAIL on F1**: security path 0.0475 [0, 0.14] on household users; F2 (0/2 418 logins refused), F3–F5, attack resistance pass (`a3-2026-10-29/final/a3-final.json`). Deployed live (monitor) 2026-10-29 05:33Z; live lab 14/14, isolation 41/41 after deploy. **A4 (`engineering/A4_AUTH_HOUSEHOLD_REVALIDATION.md`): distinct_usernames ceiling-only; fresh unseen data with household coverage; S passed selection and one-shot final (security FPR 0.0112 [0,0.034], 0.0 on households/shared, 0/2791 logins refused, SYNTHETIC sensitivity 1.0; `a4-2026-10-29/final/a4-final.json`)** | **A4 MET** for the candidate (benign side); real attack runs BLOCKED-EXT |
| Telemetry latency | Marked benign request USR01 → WAF01 → CTRL01 store | `a3-2026-10-29/tools/latency.sh` | `a3-2026-10-29/telemetry-latency.txt`: 8 requests 2026-10-29: 0.5–2.0 s (upper bound; ~0.5 s poller floor) | MET (lab scale) |

## Overall

| Gate | Status |
|---|---|
| A Infrastructure | **MET** |
| B Detection | **PARTIAL**: scripted lab scenarios only; brute force, SQLi and port scan pass (D3 under ADR-047); `net-ssh-guessing` fails D1/D2; D5 passes offline (`award-2026-12-08/`, `award-2026-12-08-d5/`) |
| C Genuine adaptation | **PARTIAL**: live learning, pivots and restart restore on CTRL01; no promotion (gate refuses on sensitive invariance, `award-2026-12-08/challenger-evaluate-20261208.log`) |
| D Enforcement | **MET** |
| E Independent value | **PARTIAL**: benign-only comparison MET; attack-side D4 measured and PASSES for brute force + SQLi pooled, but only over the static baseline (M2 does not exceed the statistical arm, `award-2026-12-08/replay-final-22-streaming.json`) |
| F Security and operations | **MET**: HTTPS API (ADR-023 revised), all telemetry mTLS, audited and constrained MCP, tested recovery |
| G Academic defensibility | **PARTIAL**: team demonstration BLOCKED-EXT |
