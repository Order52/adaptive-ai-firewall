# Project status

**Detection and adaptation status as of 2026-12-08 (gate table: `AWARD_READINESS.md`); engineering, security and operations status as of 2027-01-02.** This is the single status page.
Milestone detail is in `engineering/AUTONOMOUS_PROGRESS.md`; per-criterion evidence is
in `VALIDATION_MATRIX.md`. Older status files are in `docs/archive/` and are superseded.

## 1. Summary

The system runs end to end on a real GNS3 lab (8 VMs, 6 zone switches, 2 host
connectors; `GNS3_TOPOLOGY.md`):

* real telemetry from WAF, application and IDS sensors (mTLS-authenticated where the
  sensor supports it);
* behavioural detection and evidence correlation;
* safety-validated, verified enforcement on OPNsense and the WAF;
* an operator dashboard and an MCP interface;
* a governed online-learning lifecycle: shadow challenger, promotion gate, human
  promotion, probation rollback.

It is **not complete** against the directive's acceptance gates, and not production ready.
Attack-side results cover scripted, team-run lab scenarios only (`AWARD_READINESS.md`). Online learning now runs live on CTRL01
(learning, pivots, restart restore, gate rejection), but no challenger has passed the
gate. Its most important measured weakness: the trusted v2 models, trained on one
5.4-minute run, restrict 13 of 16 unseen legitimate users in replay (`RESULTS.md` §3a).
A candidate trained on more varied users (v3) removes those false positives but loses
measurable ML sensitivity, so it fails its predeclared criteria and is not promoted.

**Since 2026-12-31.** Password guessing spread over many addresses is caught (ADR-052: 0 of 8 addresses
restricted before, 8 of 8 after, no legitimate source restricted). The audit log is a hash chain (ADR-053). Eleven
attacks can be started from the dashboard, with measured results and their limits (ADR-054,
`engineering/DEMO_ATTACKS.md`). A path-probing rule was predeclared and then rejected by its own criterion (ADR-055).
Candidate models no longer train on uncapped data from one busy source. The lab starts itself at boot, and backups with
a restore drill run daily. 615 unit and integration tests, 77.4 % coverage (floor 75 %). All
nine presentation requirements passed on the deployed build (`artifacts/evidence/requirements-2026-12-31-run5/`).
No detection gate changed.

**Since 2027-01-01.** A session detector that learns only from legitimate users (ADR-056) passed its protocol at the third
version: 0 of 48 fresh users flagged, then 0 of 100 in a second recording, every session-forming attack type flagged both times,
and live, ten users against ten attacks, no user restricted and every attack contained. It is deployed but only observes until the owner allows it to act
(`engineering/SESSION_DETECTOR.md`).
An audit for failures in operation found eight; all are fixed and tested, also on the live lab (ADR-057,
`engineering/FAILURE_TESTS.md`). Three independent reviews of those fixes found twenty-six more points, fixed as well.
An unplanned power cut of the whole lab the same day showed two more: VMs took two minutes to boot (now about 6 s), and a sensor sent
its whole log again, which paused automatic protection. Both are fixed and tested live. Testing a
power cut during a controller outage (F9) then failed three times: waiting requests were lost. After the fixes, 3,000 of 3,000 arrived.
808 unit and integration tests (743 on 2027-01-01), 79 % coverage. All nine presentation requirements pass on the build of
2027-01-02 (`artifacts/evidence/requirements-2027-01-02-run4/`; every run of that day, and what was found: `qa/REPORT_2027-01-02.md`). On 2027-01-01 an earlier run failed the 100 ms limit at 117 ms: garbage-collection
pauses, older than these changes, now removed.

**Since 2026-11-21 (first attack-side and live-adaptation measurements;
`FINAL_YEAR_PLAN.md`, `artifacts/evidence/final-year-2026-11-21/`).**
Correction: the team's brute-force (2026-11-07, 3 test + 1 validation) and SQL-injection
(2026-11-09, 1) runs were already on CTRL01; earlier versions of this page said no attack run existed.

- *Brute force, offline replay of the 3 test runs:* ML strategy contained the attacker in 3 of 3 runs,
  first action after 2.4 to 5.2 s; static rules 0 of 3. **But the ML strategy restricted all 6
  legitimate background users** (gate D3 fails; the statistical arm flagged none).
- *Strategy (2026-11-24, owner decision, ADR-045):* the controller now starts with the `statistical`
  strategy (`initial_strategy`). D3 is not yet re-measured: it needs fresh team runs.
- *Promotion gate with real attack data (first time):* 6 of 7 checks pass (attack recall 1.0 on 30
  windows; benign FPR 0.0017 vs the champion's 0.9462); `sensitive_invariance` fails on `auth_fail_frac`.
  Not promoted.
- *Live adaptation:* 6 vouched users over 100 minutes, challenger `n_learned` 607 to 1182. On an unseen
  user it flagged 74.5 % of windows against the champion's 100 % (needed at most 50 %): gate A1 fails.
- *Restart safe* (1182 before and after) and poisoning counts equal to the M4 baseline.
- Brute force (6) and SQL injection (7, as of 2026-12-08) have the test runs the scorecard needs; port scan, SSH guessing and content discovery each have 3 test runs plus 1 validation run (as of 2026-12-08): port scan clears D1-D4, SSH guessing clears the approved N1-N3 shadow-detection substitute (D1/D2 stay structurally unpassable), content discovery is contained in all 3 and (as of 2026-12-08) its D5 new-family comparison **passes** too (see below). ADR-047 (behaviour-only evidence observe-only) is accepted and deployed; D3 **passes, confirmed** on the predeclared 6-run fresh series (3 brute force + 3 SQL injection, 2026-12-08) — 0 of 0 legitimate sources restricted, 1.0 success, in every run — with one disclosed caveat: the series ran back-to-back in one session rather than hours-apart separate sessions as predeclared (`artifacts/evidence/award-2026-12-08/README.md`).
- **Since 2026-12-08 (ADR-050, owner-approved 2-attempt budget each for A1/A3/D5):** a masked-HST + frozen sensitive-feature guard design now **passes A1 on fresh live data** (champion 79.8%, challenger 8.5%, needed <= half; also passes with the already-deployed plain challenger alone) and **passes A3's `sensitive_invariance` on both holdouts** (every per-feature delta now >= 0, vs ADR-048's -1.0). **D5 now passes**: a new, longer introduction run (237 s) clears the classifier's 20-window floor and the new-family recall jumps from 0.0 to 0.8611 with non-overlapping CIs, no FPR or known-family cost. None of this is a live promotion: ADR-050's design exists only as offline/analysis code, not wired into the production promotion path (`docs/AWARD_READINESS.md` §3b). Full evidence: `artifacts/evidence/award-2026-12-08-adr050/`, `award-2026-12-08-d5/`.

**Since 2026-10-29.**

- *A3: authentication controls redesigned.* Per-account evidence and login-only
  graduated controls. On new unseen-user data, candidate S passed selection: 0 of 1 837
  legitimate logins refused, no site-wide restriction, FPR ≤ 0.0031. SYNTHETIC
  attack-resistance arithmetic passed. **The one-shot final evaluation on Phase E failed
  (F1).**
  - The login controls again caused no friction: 0 of 2 418 logins refused.
  - But S's security path flagged 4.75 % of windows from legitimate multi-account
    ("household") users, who were absent from the selection set.
  - S is not promoted.
- *Network novelty on varied non-web benign traffic.* NV1 **failed** its one-shot test
  (unfamiliar 6.8 %, one heavy user hit the host-sweep ceiling). NV2, a new predeclared
  protocol with stratified heavy-habit calibration, a host-sweep ceiling on internal or
  unanswered destinations, and fresh unseen users, **passed** its one-shot test:
  unfamiliar 0.6 % [0.2, 1.2] on 22 users, no strong verdict. This covers the benign
  false-unfamiliar rate for this lab population only. Attack recall is unmeasured, and
  the detector stays in shadow.
- *Incremental supervised learning (river ARF/HAT).* Built with a full governance
  lifecycle; benchmarked on SYNTHETIC data only.
- *A4: AUTH household correction.* A3's final failed because households (multi-account
  addresses) were absent from selection and `distinct_usernames` calibrated at 1. A4
  makes `distinct_usernames` ceiling-only (fires at >= 5 accounts) and measures FPR on
  household and shared sets too. On fresh unseen data with household coverage, candidate
  S **passed** selection and the one-shot final: security-path FPR 0.0112 [0,0.034]
  overall, 0.0 on households and shared addresses, 0 of 2 791 logins refused. SYNTHETIC
  sensitivity preserved. Not promoted; monitor mode. No real attack-detection claim.
- *Dashboard* gained network-novelty, pf server-block and login-control panels, verified
  live (0 console errors); the misleading candidate "gate passed" status was relabelled.
- *pf server-block evidence* (lateral-movement attempts from protected servers) runs live
  in shadow.

**Engineering readiness, 2026-11-16 (Phases 2-4 of `PRODUCTION_PLAN.md`).** The software and
its operation were brought to release quality; none of this changes the detection gaps above.

- *Quality gates in CI:* lint, `mypy --strict`, 442 unit and integration tests with a 73 %
  coverage floor (74.7 % measured), dependency audit, secret scan, CodeQL, a blocking
  image-vulnerability gate, pinned Actions, SBOM on releases (`CI_CD.md`). CI and CD ran green
  on GitHub for the first time on 2026-11-17 (commit `e963ef5`; release candidate `v1.0.0-rc.2` published); before that CD had failed on every
  run since 2026-11-11 because the Trivy action could not install its scanner. A date-dependent
  test and a vulnerable dependency were found and fixed.
- *Security review* (`SECURITY_CHECKLIST.md`): 21 checks pass, 3 accepted risks, 0 open findings.
  Token expiry and revocation, per-route role matrix tested, rate limiting and lockout, request
  size cap, security headers, hardened SSH, sandboxed controller (systemd exposure 8.3 to 2.9).
- *Operations* (`SLO.md`, `runbooks/`): readiness and Prometheus metrics endpoints, request ids
  and structured logs, retention that bounds the database (2.7 GB to 517 MB), measured capacity
  (about 2 500 requests/s ingestion ceiling with loud degradation above it), seven failure drills,
  verified backup and restore, rehearsed rollback (16 s) and certificate rotation.
- *What the drills found:* the first hand-typed restore runbook failed (stale WAL, controller left
  stopped about 4 minutes); it was replaced by a verified script. Reported, not hidden.

## 2. Gates

| Gate | Status | Main gap |
|---|---|---|
| A Infrastructure | **MET** | — |
| B Detection | **MET for D1-D4 except `net-ssh-guessing` D1/D2** | Brute force and SQL injection: contained in every run, under 6 s median; D3 passes on a 6-run series under ADR-047 (run back-to-back); port scan passes D1-D4; SSH guessing fails D1/D2 and passes the N1-N3 substitute; content discovery contained and D5 passes offline (`artifacts/evidence/award-2026-12-08/README.md`, `artifacts/evidence/award-2026-12-08-d5/README.md`) |
| C Genuine adaptation | **PARTIAL** | Live learning, pivots, restart restore and drift reports observed on CTRL01; **promotion gate exercised live 2026-10-29 on fresh A4 benign data -> correctly refuses** (attack_recall_regression has no data, sensitive_invariance fails); `promote()` refuses a failed evaluation (code + M3 tests). No promotion; monitor mode. `live-governance-2026-10-29/` |
| D Enforcement | **MET** | Live 2026-10-29: protected MGMT/DB addresses refused by the validator, attack-zone block valid but needs >=2 evidence categories to auto-apply (`live-governance-2026-10-29/`) |
| E Independent value | **PARTIAL** | D4 passes over static rules on scripted brute force and SQL injection; ML (M2) shows no measured value over statistical (M1) (`artifacts/evidence/award-2026-12-08/replay-final-22-streaming.json`) |
| F Security and operations | **MET** | API HTTPS-only with lab CA (ADR-023 revised); all telemetry mTLS (ADR-035); security review, SLOs, drills and runbooks 2026-11-16 (`SECURITY_CHECKLIST.md`, `SLO.md`) |
| G Academic defensibility | **PARTIAL** | Team demonstration and explanation, which only the team can do |

## 3. Milestones (engineering directive)

| M | Scope | Status |
|---|---|---|
| M0 | Audit, baseline, hygiene | DONE |
| M1 | Provenance-aware corroboration | DONE; SV-1 fixed by counterfactual residual windows (ADR-039), live attack confirmation pending |
| M2 | Online shadow learning, eligibility, mTLS provenance | DONE (live learning observed 2026-10-28; rate-cap bug found and fixed) |
| M3 | Champion/challenger gate, promotion, probation, rollback | DONE; live gate exercised, refuses (`artifacts/evidence/award-2026-12-08/challenger-evaluate-20261208.log`) |
| M4 | Adaptation experiments on real drift | DONE (poisoning flaw fixed; sensitivity loss traced to threshold calibration) |
| M5 | Telemetry v2, IDS-only view, liveness | DONE (found and fixed two live defects) |
| M6 | Attack-evaluation harness | DONE; used for the team runs (`artifacts/evidence/award-2026-12-08/README.md`) |
| M7 | Real GeoIP lookup and preview | DONE; directional real-country enforcement added in P5 (ADR-036) |
| M8 | Dashboard views for M2–M7 | DONE |
| M9 | Documentation consolidation | DONE (this set) |
| P1 | Benign generalization (predeclared protocol) | DONE: v2 fails on unseen users; v3 candidate fails sensitivity; neither promoted |
| P2 | Sensitive invariance mechanism + matched-window gate | DONE |
| P3 | Independent attack evaluation | DONE for scripted lab scenarios; `net-ssh-guessing` fails D1/D2 (`artifacts/evidence/award-2026-12-08/README.md`) |
| P4 | Real online adaptation | DONE for the governed loop; no promotion |
| P5 | Hardening | DONE: IDS mTLS, API HTTPS by default, directional real-country enforcement, node count reconciled |
| P6/P7 | Generalization without sensitivity loss (predeclared, `engineering/P6_GENERALIZATION_AND_SENSITIVITY.md`) | DONE, negative: no eligible candidate in P6 or P7 (A2); Phase E never collected. P7 on clean data: FPR ≤ 0.016, ≤ 1/16 users restricted, only by the AUTH rule on one forgetful user (predicted). Human decision needed (`RESULTS.md` §3c) |
| N1–N2 | Network visibility: Suricata flow/DNS/TLS/SSH metadata; residual network features; novelty detector | Live in **shadow** on ATTACK/USERS segments (ADR-042); calibration from varied benign users (NV2, validated for benign FP only) |
| N3–N4 | Supervised known-threat classifier; withheld-family novelty | Code + tests (synthetic); one offline new-family measurement passes (`artifacts/evidence/award-2026-12-08-d5/README.md`); not wired live |
| N6 | Response states, shared-address guard | Deployed (ADR-043) |
| A3 | AUTH conflict: account-aware evidence, login-scoped graduated controls (ADR-044, `engineering/A3_AUTH_CONTROLS.md`) | DONE, **negative at the final stage**: selection passed (S); final evaluation on Phase E failed F1 (security path 0.0475 on household users); F2–F5 and attack resistance passed; 0/4 255 legitimate logins refused across 5 unseen sets. Not promoted. Controls deployed live in monitor mode |
| NV1 | Network novelty on varied benign non-web traffic (`engineering/NV1_NETWORK_NOVELTY_VALIDATION.md`) | DONE, **negative**: dev 1.0 %, one-shot test on 22 unseen users 6.8 % [0.9, 15.8] and 1 strong verdict (heavy user, `dst_hosts_60` ceiling) |
| NV2 | Network novelty revalidation (`engineering/NV2_NETWORK_NOVELTY_REVALIDATION.md`) | DONE, **positive (benign FP only)**: dev 1.45 %; one-shot test on 22 fresh unseen users 0.59 % [0.16, 1.15], 0 strong. The host-sweep change was not exercised (old ceiling: 0 windows). NV2 calibration live in shadow, identical to the frozen one; not validated for detection |
| A4 | AUTH household revalidation (`engineering/A4_AUTH_HOUSEHOLD_REVALIDATION.md`) | DONE, **positive**: `distinct_usernames` ceiling-only; fresh unseen data with household coverage; S passed selection and one-shot final (security FPR 0.0112 [0,0.034], 0.0 on households/shared, 0/2791 logins refused, SYNTHETIC sensitivity 1.0). Not promoted; monitor mode |
| Item 3 | Incremental supervised classifier (river ARF/HAT), verified delayed labels, poisoning/forgetting guards, lifecycle (`ml/incremental.py`) | Code + tests; SYNTHETIC benchmark only: not clearly better than periodic RF refit. Not wired live; never enforcing. Real labelled data BLOCKED-EXT |
| Team procedure | All GNS3 scenarios incl. network (`TEAM_ATTACK_QUICKSTART.md`), withheld-family experiment (`NEW_THREAT_EXPERIMENT.md`) | Written; runs done, holdouts abbreviated (`artifacts/evidence/award-2026-12-08/README.md`) |
| N7 | §8 new-threat experiment; cold restart; dataset archive | Protocol + offline core; run measured offline (`artifacts/evidence/award-2026-12-08-d5/README.md`); restart recovered with no manual step; archive hashed |
| Directive 10-28 items 5–8 | Attack-run preparation, four-way comparison, promotion review, reliability | DONE where not blocked: `afw dataset validate`; S-ML/HYB arms and IDS alerts in datasets (runbook §4.1); `engineering/AUTO_PROMOTION_REVIEW.md` (not enabled); crash-consistent switches (ADR-040) |

## 4. Outstanding gaps, in priority order

1. **Attack-side coverage is narrow.** The scripted lab runs are done
   (`artifacts/evidence/award-2026-12-08/README.md`), but holdouts were abbreviated, the D3
   series ran back-to-back, one enforce-mode run per family is still open
   (`TEAM_RUN_CHECKLIST.md`), `net-ssh-guessing` fails D1/D2, and M2 equals M1.
2. **AUTH conflict: the controls are fixed; the candidate is not (A3, human decision
   next).**
   - The login-scoped controls passed every friction criterion on 5 unseen sets.
   - The selected ML candidate S failed its final FPR criterion: its security path
     flags legitimate multi-account addresses.
   - Phase E is consumed. A new amendment needs stratified archetype coverage, FPR
     measured on shared sets as well, a fixed `distinct_usernames` treatment, and new
     selection and final data.
   - v2 remains trusted, and the controller stays in monitor mode.
   - Limitation: the generated users never come near the AUTH thresholds (at most 3
     failures on one account). Friction for real users who fail 5 or more times is shown
     only by SYNTHETIC friction runs.
3. **False-positive correction reaches the shadow challenger only.** Operator vouching
   (`operator_vouching` in `src/afw/config.py`; `src/afw/services/shadow.py`) makes a vouched
   source's windows learnable and overrides policy taint, never evidence taint. The champion
   keeps its false positives until a gated, human promotion; none has happened.
4. **Calibration side of sensitive invariance** (P2): the gate correctly rejects
   challengers whose recalibrated threshold loses sensitivity; whether to bound
   recalibration is an open design question.
5. **Hardening.** Done: FW01 IDS-feed heartbeat (ADR-037) and RELP for WAF01/APP01 (ADR-038).
   Left: FW01's IDS feed cannot use RELP (OPNsense), so it keeps a ~100 s loss window.
   Real-country inbound enforcement can only be verified by read-back in this lab.
6. **Residual poisoning risk** from 2 or more colluding similar sources (corrected 2026-12-08; the original 2026-11-21 A2 data already showed this at 2 sources, previously misstated as 4 or more).
7. **Network-wide visibility is partial; network novelty is validated for benign FP only.**
   - *Visibility.* Only the ATTACK and USERS segments cross FW01's Suricata.
     DMZ/APP/DB/MGMT and intra-segment traffic are invisible, and TLS is opaque beyond
     SNI/version. Expanding the sensors was assessed and **not enabled**
     (`engineering/SENSOR_EXPANSION_DECISION.md`): server sources are never assessed,
     and FW01's flow tracking would capture client→WAF01 traffic twice. Instead, pf
     blocks of protected server/management sources are now forwarded and shown in shadow
     (lateral-movement evidence; verified end to end with `afw lab verify`). Recall
     against a real compromise needs a team lateral-movement scenario.
   - *NV1 failed; NV2 passed* on fresh unseen users (0.6 %, no strong verdict). Limits:
     a single lab population with modelled habits. A validation heavy user just above
     the trained DNS range gave 14 % unfamiliar windows. The host-sweep change was not
     exercised by the test data.
   - *Network attack side* is measured only for scripted port scan and SSH guessing (N1-N3,
     offline replay, `artifacts/evidence/award-2026-12-08/net-records-final.json`). The
     incremental classifier is not wired live.

## 5. Is it ready as a final-year project?

* **Ready to present as a working, carefully engineered system**, with real
  infrastructure, verified enforcement, governed adaptation and honest negative results.
* **Ready to claim detection only for the scripted lab scenarios measured**
  (`artifacts/evidence/award-2026-12-08/README.md`): `net-ssh-guessing` fails D1/D2, holdouts
  were abbreviated, ML adds no measured value over statistical, and no challenger has been
  promoted. Full detail: `AWARD_READINESS.md`.
* The team must be able to run `FINAL_DEMO.md` and explain `ARCHITECTURE.md`,
  `ADAPTATION_DESIGN.md` and `RESULTS.md` §3 themselves (Gate G).

## 6. Documentation map (directive Phase 11 deliverables)

| # | Deliverable | File |
|---|---|---|
| 1 | Architecture | `ARCHITECTURE.md` (+ `GNS3_TOPOLOGY.md`, `ARCHITECTURE_DECISIONS.md`) |
| 2 | Component inventory | `COMPONENT_INVENTORY.md` |
| 3 | AI research | `AI_RESEARCH.md` |
| 4 | Adaptation design | `ADAPTATION_DESIGN.md` (+ `engineering/M2_*`, `M3_*`, `M4_*`) |
| 5 | Threat model | `THREAT_MODEL.md` |
| 6 | Experiments | `EXPERIMENTS.md` |
| 7 | Results | `RESULTS.md` |
| 8 | Security and limitations | `SECURITY_AND_LIMITATIONS.md` |
| 9 | Deployment | `DEPLOYMENT.md` |
| 10 | Operator guide | `OPERATOR_GUIDE.md` (+ `MCP_GUIDE.md`) |
| 11 | Final demo | `FINAL_DEMO.md` |
| 12 | Validation matrix | `VALIDATION_MATRIX.md` |
| 13 | Project status | this file |
| 20 | Final report (direct answers) | `FINAL_REPORT.md` |
| 14 | Security review | `SECURITY_CHECKLIST.md` |
| 15 | Service levels, capacity, drills | `SLO.md` |
| 16 | Runbooks | `runbooks/README.md` |
| 17 | CI/CD and supply chain | `CI_CD.md` |
| 18 | Path to production | `PATH_TO_PRODUCTION.md` |
| 19 | Finish plan (what was done and when) | `PRODUCTION_PLAN.md` |
| 20 | Superseded status snapshots | `archive/` |
