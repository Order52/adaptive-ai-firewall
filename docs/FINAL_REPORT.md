# Final report — self-learning network firewall

**2026-10-29; section 5 added 2026-11-16; sections 1, 3 and 4 updated 2026-12-07 with the
first live in-lab attack results.** Direct answers to: what has actually been demonstrated,
what failed, what remains open, and whether the system satisfies the original vision.
Everything here is backed by evidence under `artifacts/evidence/`; nothing is asserted
without a measurement. Offline recorded-traffic results are on a **separate gate** and
never advance the live GNS3 gate (`engineering/GATE_STATES.md`). The full, dated gate log
behind the 2026-12-07 update is `docs/FINAL_YEAR_PLAN.md`; per-run evidence is
`artifacts/evidence/final-year-2026-11-21/` and `artifacts/evidence/final-year-2026-12-06/`.

**Update, 2026-12-08 results.** Where the text below says otherwise, `AWARD_READINESS.md` §1 and
`artifacts/evidence/award-2026-12-08/README.md` supersede it: D3 passes under ADR-047 (series
run back-to-back); port scan passes D1-D4; `net-ssh-guessing` fails D1/D2; D5 passes offline
(`artifacts/evidence/award-2026-12-08-d5/README.md`). Scripted lab scenarios only, abbreviated
holdouts, ML adds no measured value over statistical (M2 = M1), nothing promoted, not
production ready.

---

## 1. What has actually been demonstrated

**On the live lab, under real attack traffic (new, 2026-11-21/2026-12-06):**
- Team-run brute-force (3 test runs) and SQL-injection (4 runs) attacks, scored against
  the predeclared gates D1-D4: both families **contained** (100% of attack sources, under
  6s to first action) and **faster than the 180s budget**. Static rules caught 0 of either.
- **Both families also failed no-collateral-harm (D3):** the ML strategy restricted
  legitimate background users in every run (44-57% of legitimate requests affected,
  against a 98% requirement). The statistical-only strategy matched the ML strategy's
  containment and speed on the same runs **with zero measured false positives**, which is
  why the controller's default strategy was changed to `statistical` (ADR-045, 2026-11-24).
- Port scan, SSH guessing and a new-family (content-discovery) comparison each have 2 of
  the 3 independent runs the scorecard requires — not yet enough to score.
- A narrow, disclosed exception to "this project generates no attack traffic": the
  dashboard now has an admin-only, disabled-by-default live demo-attack trigger
  (ADR-046) that re-runs these same fixed, team-reviewed scenarios on demand for
  presentation. Its traffic is tagged dataset purpose `demo` and is refused everywhere a
  result above is computed, so it can never be mistaken for one of these measurements.

**On the live lab (real, verified):**
- Reproducible 8-VM lab, zone isolation **41/41**, idempotent deploy, whole-lab
  cold-restart recovery, and **self-recovery** from the (institutional) host's unattended
  reboots (GNS3 auto_start).
- mTLS telemetry with loss-free delivery under controlled faults; heartbeats expose stale
  sensors; captured datasets equal the WAF log exactly.
- **Enforcement**: read-back-verified OPNsense/WAF blocks and rate limits, auto-expiry,
  protected-address refusal (shown live), shared-address guard.
- **Safety**: an anomaly alone never blocks (≥ 2 independent evidence categories); stale
  sensors pause automatic enforcement.
- **Governed learning lifecycle runs live** and correctly **refuses** promotion of an
  unqualified challenger (shown live).
- **Benign generalisation proven**: login controls (A4) 0.0 FPR on households/shared
  addresses, 0/2 791 logins refused; network novelty (NV2) 0.0059 FPR on 22 unseen users.
- **FW01 Suricata OOM fixed** (2560 MB + 1 GB swap), persistent across **3 reboots** via a
  boot hook; net_dns telemetry confirmed working.

**Offline, on real recorded attack traffic (CIC-IDS2017; separate gate; audited):**
- The feature pipeline + a RandomForest detect **brute force** at **0.846 recall
  (CI [0.78, 0.90]), 0 FP on 13,499 benign windows** — **audited as behaviour-driven, not
  host/port-identity leakage** (behaviour-only features 0.85–0.90; identity-only 0.0;
  survives a 300 s anti-overlap gap).
- **Self-learning on a genuinely independent capture** (CIC Friday — different day, family
  and tool): a challenger learns the withheld family (recall **0.0 → 0.625** on untouched
  held-out; one seed). **That run did not show retention** — see
  `engineering/ERRATUM_FORGETTING.md`: over 10 seeds on held-out data the incremental learner
  is unstable without rehearsal (old-family recall 0.78 ± 0.36, down to 0.08) and stable with
  it (0.999). Still the strongest adaptation evidence in the project, but conditional on
  rehearsal.
- Cross-protocol generalisation **within** brute force (FTP → withheld SSH 0.99).

## 2. What failed / the honest limits

- **The models are family-specific.** A brute-force model detects only **0.11** of a
  different day's attacks; even trained on Friday, detection is only **0.27** (port scan /
  botnet / DDoS are hard for window-level behaviour features). It learned brute-force
  behaviour, **not** a universal attack detector.
- **The fixed scan ceiling misses a real slow scan.** A 997-port NMAP scan spread over the
  afternoon triggered the 15-ports/60 s ceiling in only **1 of 79** windows (0.9 % benign
  false-strong). Fixed ceilings catch fast scans only.
- **Incremental ≯ batch.** A fair prequential comparison: ARF recall 0.94 but precision
  0.77 / FPR 0.0045; periodic batch RF recall 0.89 but precision 0.90 / FPR 0.0016 and
  slightly cheaper to train. **No "continuous learning is superior" claim.**
- **Earlier overclaims were corrected by audit:** the "frozen ARF 0.0" was a data-ordering
  artifact; "SSH→FTP 0.0" was a port-feature artifact; "0 FP" is sample-bounded (CI upper
  ≈ 0.0003), not absolute; "FTP→SSH 0.99" is not universal zero-day.
- **No eligible champion** from P6/P7/A3 model selection on the lab (A4 fixed only the
  benign/household side); the trusted v2 over-fits and stays monitor-only.
- **Offline ≠ lab.** All offline results are CIC-domain and do **not** transfer to the lab
  without re-training (different benign population). They can **never** advance the live gate.

## 3. What remains open

**Live GNS3 attack detection (gates B, E) is now partly measured, not blocked.** Generating
attack traffic in the lab was, and remains, a boundary this project does not cross itself
(`scripts/demo_attack.sh` re-runs only the team's own fixed, reviewed scenarios, under an
admin-only dashboard control, never invents new attack behaviour); the team ran it
(`docs/TEAM_ATTACK_QUICKSTART.md`) for brute force and SQL injection, and §1 above and
`docs/FINAL_YEAR_PLAN.md` §5 report the results, including the failure (D3). What is still
open:
- `net-ssh-guessing` D1/D2 fail (structural); holdouts were abbreviated; enforce-mode runs per
  family are open (`TEAM_RUN_CHECKLIST.md`).
- A governed promotion (→ gate C) still needs a challenger that passes the gate; none has.
- The team demonstration and explanation (→ gate G) are still open.

## 4. Does it satisfy the original vision of a self-learning network firewall?

**Partially, and honestly measured — not a finished, proven self-learning firewall.**

| Vision element | Verdict |
|---|---|
| Learns legitimate behaviour (benign) | **Yes, proven on the lab** (A4, NV2) |
| Learns known malicious behaviour | **Yes for brute force, offline & audited; family-specific**; and **on the live lab**, brute force + SQL injection are now contained (D1/D2 PASS); port scan passes D1-D4, SSH guessing fails D1/D2, content discovery contained (`artifacts/evidence/award-2026-12-08/README.md`) |
| Recognises previously unfamiliar malicious behaviour | **Partial** — cross-protocol within brute force; **fixed scan detection misses slow scans**; the content-discovery (new-family) comparison passes offline only (`artifacts/evidence/award-2026-12-08-d5/README.md`) |
| Improves future detection through adaptation | **Yes, offline, on independent data (0 → ≈0.68 over 10 seeds; retention needs rehearsal); modest**; not better than batch; not shown live |
| Safe model governance | **Yes** — gate refuses unqualified promotion live; nothing promoted; gates intact |
| Real network enforcement | **Yes** — verified, read-back, guards, 41/41 |
| No collateral harm under attack | **Passes on the confirmation series under ADR-047** (`artifacts/evidence/award-2026-12-08/README.md`); the earlier ML configuration restricted legitimate users in every measured run, and `statistical` remains the default (ADR-045) |
| Independent value beyond static rules | **Yes, over static rules** (D4 PASS, pooled brute force + SQL injection: both adaptive arms beat static); **not yet beyond the statistical arm** — ML does not measurably improve on the statistical arm in these runs (`artifacts/evidence/award-2026-12-08/replay-final-22-streaming.json`) |

**Summary.** The project is a genuinely engineered, safety-first adaptive firewall with a
rigorous, **self-audited** methodology. It **demonstrates real — if modest and
domain-limited — self-learning**: on a completely independent capture it learns a new
attack family, and keeps the old one only when rehearsal is used (without it, forgetting
can be catastrophic). **On the live lab it now also contains real brute-force and
SQL-injection attacks**, faster than the project's own budget, beating static rules —
with **collateral harm measured under the earlier ML configuration**, which is why the
project made the statistical strategy the default (ADR-045) and behaviour-only evidence
observe-only (ADR-047). It does **not** demonstrate general live attack detection (scripted lab
scenarios only; SSH guessing fails D1/D2), and it does **not** show that the ML strategy beats
the statistical one — only that both beat static rules. By the project's own honest standard — *meaningful,
independently measurable adaptation and reliable protection, not artificial detection
numbers* — it has achieved **reliable protection** and **governance** fully, **measurable
live attack containment** on scripted scenarios, and the **broader measurable adaptation**
partially and offline; a qualifying promotion is what's left.

---

*Supporting detail:* `archive/COMPLETE_DOSSIER_2026-10-29.md` (offline-CIC detail, superseded
on live-attack status), `engineering/OFFLINE_CIC_AUDIT.md`, `OFFLINE_INDEPENDENCE.md`,
`REVISED_ASSESSMENT.md`, `GATE_STATES.md`, `RESULTS.md`, `FINAL_YEAR_PLAN.md`.

---

## 5. Engineering quality, security and operations (added 2026-11-16)

These results concern the software and its operation, not detection effectiveness (sections 1-4
are unchanged and still govern what may be claimed about detection).

| Area | Result | Evidence |
|---|---|---|
| Quality gates | Lint, strict typing, 442 tests with a coverage floor (74.7 % measured, floor 73 %), dependency audit, secret scan, CodeQL, blocking image-vulnerability gate, pinned Actions, SBOM; CI and CD green on GitHub since 2026-11-17 | `CI_CD.md`; a date-dependent test and a vulnerable dependency (CVE-2026-126360) were found and fixed |
| Security review | 21 checks pass, 3 accepted risks (SSH password login, evidence-frozen patching, five non-expiring legacy tokens), 0 open | `SECURITY_CHECKLIST.md`; controller systemd exposure 8.3 to 2.9; per-route role matrix tested |
| Reliability | Crash recovery 9.3 s; silent sensor detected at 151 s and cleared in 4 s; rollback and roll-forward 16 s each; full disk and FW01 reboot drilled with a safe end state | `SLO.md` drills A-G |
| Capacity | Ingestion ceiling about 2 500 requests/s, loud degradation above it; API 1 283 requests/s, p95 35 ms (synthetic, local) | `SLO.md`; `scripts/loadtest.py` |
| Data | Database 2.7 GB to 517 MB; retention added for the one unbounded table | `runbooks/database-maintenance.md` |
| Recovery | Verified encrypted backups; restore script with pre-restore copy; certificate rotation rehearsed | `runbooks/backup-restore.md`, `credential-rotation.md` |

**What the drills found, stated plainly.** The first hand-typed restore procedure failed: an
unreadable temp file stopped a command chain, leaving the controller stopped for about four
minutes with a stale write-ahead log beside a different database file. The database was
recovered by verifying it against the backup checksum, and the procedure was replaced by a
script that removes the log first, checks the checksum and integrity before starting, and keeps
a pre-restore copy. The lab was in monitor mode with no active blocks, so there was no
enforcement effect.

## 6. What is still open, and the path to production

Detection and adaptation under attack are now partly measured (section 1, section 3): the
result that decides whether the system works has started coming in, and it is mixed —
real containment on scripted scenarios, with a disclosed safety failure under the earlier ML
configuration. A qualifying promotion and testing beyond scripted lab scenarios are what's left
of the detection question. `PATH_TO_PRODUCTION.md` lists, in priority
order, what separates this prototype from a deployable product (high availability, SSO
and vaulted secrets, enterprise PKI, SIEM export, wider sensor coverage, scale testing,
compliance mapping). It is a statement of scope, not a plan to build them here.
