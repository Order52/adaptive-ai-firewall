# AI-Adaptive-Firewall

[![CI](https://github.com/Order52/adaptive-ai-firewall/actions/workflows/ci.yml/badge.svg)](https://github.com/Order52/adaptive-ai-firewall/actions/workflows/ci.yml)
[![CD](https://github.com/Order52/adaptive-ai-firewall/actions/workflows/cd.yml/badge.svg)](https://github.com/Order52/adaptive-ai-firewall/actions/workflows/cd.yml)
[![CodeQL](https://github.com/Order52/adaptive-ai-firewall/actions/workflows/codeql.yml/badge.svg)](https://github.com/Order52/adaptive-ai-firewall/actions/workflows/codeql.yml)

**An application-aware firewall that learns what "normal" traffic looks like for a
specific web app, scores deviations from it, and acts only through a chain of
human-governed safety checks.** Built and evaluated end-to-end in an isolated GNS3
network lab, on top of production-grade enforcement engines (OPNsense + pf, Suricata
IDS, an OWASP CRS WAF) — the project's own contribution is the AI control plane that
closes the loop between them:

> **Observe → Detect → Correlate → Decide → Validate → Enforce → Verify → Learn.**

A model that learned only from ordinary users scores how unusual each source behaves. That is added to what the
WAF, the login guard and the intrusion sensor saw, as one 0–100 evidence score. A
non-ML validator has final veto power over every action. A background "shadow"
model continuously retrains itself and is evaluated against the live one — but a
challenger can only replace the live model after it passes a safety gate **and** a
human approves the promotion. Nothing the system learns from live traffic ever
reaches the real firewall unsupervised.

![The dashboard during a web attack on the lab](docs/figures/fig-g-dashboard-attack.png)
*The dashboard during a real attack in the lab, in presenter view: who is attacking, the evidence and
its score, what the AI decided, and the restriction read back from the device.*

## Start here

| If you want... | Read |
|---|---|
| A 5-minute explanation to give someone (prof, teammate, interviewer) | [`docs/EXPLAIN_THIS_PROJECT.md`](docs/EXPLAIN_THIS_PROJECT.md) |
| A plain-language walkthrough of how everything works, AI included | [`docs/HOW_IT_WORKS.md`](docs/HOW_IT_WORKS.md) |
| The system architecture, trust boundaries and failure behavior | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| What it defends against, and how | [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) |
| What's proven, what's limited, and what's honestly unfinished | [`docs/SECURITY_AND_LIMITATIONS.md`](docs/SECURITY_AND_LIMITATIONS.md) |
| Full milestone-by-milestone status and acceptance gates | [`docs/PROJECT_STATUS.md`](docs/PROJECT_STATUS.md) |
| The direct final-report answer: demonstrated, failed, still open, vs. the original vision | [`docs/FINAL_REPORT.md`](docs/FINAL_REPORT.md) |
| How this is tested, scanned, and shipped as a container | [`docs/CI_CD.md`](docs/CI_CD.md) |
| Test cases and test reports, including what was not tested | [`docs/qa/`](docs/qa/README.md) |
| Telling the firewall what to do in your own words | [`docs/ASSISTANT.md`](docs/ASSISTANT.md) |
| How to change something here: branches, tests, reviews | [`CONTRIBUTING.md`](CONTRIBUTING.md) |

## What's real vs. simulated

This is worth saying up front, because it's a strength of the project, not a caveat
to bury:

- **The pipeline is 100% real.** Real mTLS-authenticated telemetry, real detector
  math (scikit-learn, River), real OPNsense/WAF API calls, real verification that an
  enforcement action actually took effect on the live backend.
- **Country-level blocking is real** — enforced via genuine GeoIP network tables
  pushed to OPNsense, not a lookup table pretending to block, capped at 40,000
  networks per direction as a demonstrable safety bound.
- **Traffic *scenarios* are the one deliberately simulated piece.** Attack traffic
  comes from scripted, team-run scenarios (e.g. credential brute-force via hydra) on
  an isolated attacker VM — not live internet attackers, because running real
  attack tooling against a public target isn't appropriate for a university project.
  This is disclosed, never hidden; see `docs/engineering/` for individual scenario
  reports. The dashboard's admin-only, disabled-by-default "Demo" tab (ADR-046)
  triggers the same fixed scenarios the same way, for live presentation; its traffic
  is captured as dataset purpose `demo`, refused everywhere a result is judged, and
  is never a substitute for the team's own evaluation runs above.

## Quick start

```bash
# dev toolchain
uv sync
uv run pytest                 # unit + integration tests (+live-lab tests with AFW_LAB=1)
uv run mypy src && uv run ruff check src tests

# lab (GNS3 running — see docs/DEPLOYMENT.md for first-time host setup)
afw lab status                # node inventory + state
afw lab verify                # zone isolation checks

# AI / models
afw train status                               # profiles + models (empty on a fresh checkout; populated on CTRL01)
afw experiment replay --datasets <held-out>    # model comparison

# controller + dashboard (on CTRL01 via systemd, or locally)
afw serve                     # :8080, HTTPS when AFW_TLS_CERT/KEY set; dashboard at /
claude mcp list                # confirm the `afw` MCP server is Connected
```

Controller as a container (built, scanned for CRITICAL vulnerabilities and published by CD on
every merge to `main`; see `docs/CI_CD.md`; if `docker pull` is denied, the GHCR package is still
private: the repository owner sets it to public under Packages → Package settings):
```bash
docker pull ghcr.io/order52/adaptive-ai-firewall:latest
docker run -p 8080:8080 -v $PWD/config:/app/config:ro \
  -v afw-secrets:/app/secrets -v afw-var:/app/var \
  ghcr.io/order52/adaptive-ai-firewall:latest
```

Dashboard, topology and desktops from another computer: `docs/REMOTE_ACCESS.md`. Dashboard only, over an SSH tunnel:
```bash
ssh -N -L 18080:10.77.50.10:8080 gns3@<host>
# then open https://localhost:18080/
# trust ~/.config/afw/pki/lab-ca.pem; token at ~/.config/afw/api/dashboard.token
```

## Architecture, at a glance

```
Claude / operator ──(MCP or HTTPS)──► controller API ──► validator ──► enforcement
                                           │                              │
                                   telemetry → features                FW01 (OPNsense pf+IDS)
                                   → 3 ML detectors                     WAF01 (OWASP CRS)
                                   → evidence score                           │
                                           │                        verified read-back
                                  shadow model (background,
                                  gated promotion only)

Data plane:  Client → FW01 → WAF01 → App → DB      (every box is a real VM, real software)
```

Modular monolith with hexagonal boundaries (`domain` / `ports` / adapters); SQLAlchemy
confined to `persistence`; everything crossing a boundary is a typed Pydantic model.
Full breakdown of flows and trust boundaries: `docs/ARCHITECTURE.md`.

### The lab network itself

![AI-Adaptive-Firewall lab topology](docs/figures/fig-topology.png)
*16 real GNS3 nodes — 8 VMs, 6 zone switches, 2 host connectors — colour-coded by
security zone exactly as the live canvas is. Every arrow is a path the firewall's own
policy enforces, verified by 41 automated reachability checks (`afw lab verify`), not
just drawn this way. Full detail: `docs/GNS3_TOPOLOGY.md`.*

![Adaptation lifecycle observed live on real traffic](docs/figures/fig-c-adaptation-lifecycle.png)
*This is the adaptive loop in practice, captured on genuine lab traffic: real users
exercise new routes, drift is detected, a candidate model is trained and put through
the anti-poisoning gate, and only then — reviewed — is it promoted. Attacker traffic
cannot define "normal" on its own: no single source can pass the gate alone; two or more
colluding sources can still poison the shadow challenger, which is why promotion needs the gate and a human (`docs/SECURITY_AND_LIMITATIONS.md`).*

## Tech stack

| Layer | Technology |
|---|---|
| Lab infrastructure | GNS3 + QEMU — every node is a real VM |
| Firewall | OPNsense (FreeBSD), controlled only via its own HTTPS REST API |
| Controller | Python 3.12, FastAPI, Uvicorn, Pydantic |
| ML detectors | scikit-learn (Isolation Forest), River (online half-space trees), NumPy |
| Telemetry transport | mutual TLS — sensors authenticate to the controller, not just the other way round |
| Storage | SQLite (WAL) by default on the controller; PostgreSQL supported via SQLAlchemy + Alembic |
| Dashboard | Plain HTML/CSS/JS served by the controller, HTTPS JSON API with bearer tokens |
| AI-agent control surface | MCP (Model Context Protocol) — same validated actions as the dashboard |
| Provisioning | Ansible playbooks, driven by the project's own `afw` CLI (Typer) |

## Evidence at a glance

Every claim is labelled by where it comes from. Nothing marked UNMEASURED is claimed.

| Claim | Label | Result | Source |
|---|---|---|---|
| Zone isolation and enforcement path work on the real lab | MEASURED (live) | 41/41 reachability checks; verified block/unblock on OPNsense and WAF | `afw lab verify`, `docs/VALIDATION_MATRIX.md` |
| Brute-force detection on recorded real attacks | OFFLINE (CIC-IDS2017, not this lab) | RandomForest recall 0.846 at 0 false positives on 13,499 benign windows; behaviour-only features 0.895 | `docs/engineering/OFFLINE_CIC_AUDIT.md` |
| False positives on unseen legitimate users | MEASURED (lab replay) | v2 restricts 13 of 16 users: **a known weakness**; new login controls refuse 0 of 2,791 logins | `docs/RESULTS.md` §3a, `docs/engineering/A4_AUTH_HOUSEHOLD_REVALIDATION.md` |
| Network novelty false-unfamiliar rate | MEASURED (lab, benign only) | 0.59 % [0.16, 1.15] on 22 unseen users | `docs/engineering/NV2_NETWORK_NOVELTY_REVALIDATION.md` |
| Brute-force and SQL-injection detection by the deployed system, team-run attacks | **MEASURED** (18 attack-bearing test runs on record: 6 brute-force, 7 SQL-injection) | attacker contained in every run, first action after 2.0 to 5.2 s; static rules 0; **the old ML strategy restricted both legitimate background users in every run** (statistical arm: 0), which is why `statistical` is the default (ADR-045). ADR-047 (behaviour-only evidence observe-only) is **accepted and deployed to the lab, and confirmed on a fresh 6-run series** (3 brute-force + 3 SQL-injection runs never seen under any configuration before): 0 of 0 legitimate sources restricted, 1.0 legitimate request success, in every one. D1/D2/D3 now all PASS for both families; M1 and M2 remain identical on every metric | `artifacts/evidence/award-2026-12-08/` (final scorecard and run evidence), `docs/AWARD_READINESS.md` |
| Attack recall for port scan, SSH guessing, content discovery | **port scan: MEASURED**, clears D1-D4 (3 test runs + validation); **SSH guessing: MEASURED via a separate shadow-detection gate** (N1-N3, 3 test runs + validation, 0 harm; D1/D2 structurally unpassable, FW01 drops the traffic before the app); **content discovery: contained in all 3 test runs + validation, and its new-family learning comparison (D5) now PASSES** (recall 0.0 -> 0.8611 on a fresh, longer introduction run, non-overlapping CIs, no FPR or known-family regression; owner-approved amendment, 2026-12-08). Exact list: `docs/TEAM_RUN_CHECKLIST.md` | `docs/AWARD_READINESS.md` |
| Adaptive model promotion | MEASURED (live gate), none promoted | the promotion gate correctly refused every unqualified challenger | `docs/engineering/GATE_STATES.md` |
| Service levels, capacity, failure drills | MEASURED (live) | about 2,500 events/s ingest ceiling; 7 failure drills ended in the documented safe state | `docs/SLO.md` |

## Measured, not just designed

Every number below comes from committed evidence files, never a synthetic demo —
see `docs/figures/README.md` for exact sources and regeneration commands, and
`docs/RESULTS.md` for the full write-up, including the results that don't flatter
the project.

<table>
<tr>
<td width="50%">

![No false positives on the live lab sources](docs/figures/fig-b-zero-false-positives.png)
*On the lab's live benign sources (the population the profile was built from), every
source scores below every detector's threshold. **On unseen legitimate users this does not
hold**: in replay the trusted v2 models restrict 13 of 16 (`docs/RESULTS.md` §3a), which is
why the system runs in monitor mode.*

</td>
<td width="50%">

![Detector scoring cost](docs/figures/fig-a-detector-latency.png)
*The measured price of the ML detector over the statistical one, at the same
validation false-positive rate: ~800× the latency for a potentially richer signal.*

</td>
</tr>
</table>

![Explainable detection on a live assessment](docs/figures/fig-f-explainable-detection.png)
*Every risk score is explainable, not a black box: occlusion-based attribution on a
real live assessment shows exactly which features drove this source's score up —
here, a health-probe process correctly flagged for hitting an unknown route and
never logging in, not an attack.*

## Project status

The system runs end to end on the real lab: telemetry, detection, correlation,
validated and verified enforcement, a dashboard, an MCP interface, and a governed
online-learning lifecycle (shadow challenger → gate → human promotion → probation
rollback). It is run in **monitor mode** by default because the current detectors
still have a measurable false-positive rate on genuinely new (but benign) traffic —
this is shown live, not hidden, and is exactly why the mode-tiered safety design
exists. Attack-side results exist for scripted, team-run lab scenarios only
(`docs/AWARD_READINESS.md`; the holdout runs were abbreviated). For the authoritative, milestone-by-milestone breakdown of
what's done, partial, and open, see `docs/PROJECT_STATUS.md`.

**Engineering and operations (2026-11-16).** CI gates (lint, strict types, tests with a
coverage floor, dependency audit, secret scan, CodeQL, image scan), a security review
(`docs/SECURITY_CHECKLIST.md`), measured capacity and failure drills (`docs/SLO.md`),
runbooks (`docs/runbooks/`) and a path to production (`docs/PATH_TO_PRODUCTION.md`). Attack-side
evaluation covers scripted lab scenarios only (`artifacts/evidence/award-2026-12-08/README.md`):
`net-ssh-guessing` fails D1/D2, the ML arm shows no measured advantage over the statistical one,
and no general detection effectiveness is claimed. It is not production ready.

## Documentation map

The "Start here" table above covers what most readers need. Everything else:

| Doc | Purpose |
|---|---|
| `docs/VALIDATION_MATRIX.md` | Every acceptance criterion → tests → evidence |
| `docs/COMPONENT_INVENTORY.md` | Nodes, ports, source tree, entry points |
| `docs/ARCHITECTURE_DECISIONS.md` | Architecture decision records (ADR-001…059) |
| `docs/AI_RESEARCH.md` | Research question, contribution, detectors, leakage controls |
| `docs/ADAPTATION_DESIGN.md` | Online learning, promotion gate, rollback, in depth |
| `docs/EXPERIMENTS.md` / `docs/RESULTS.md` | Methodology and measured results, including negative ones |
| `docs/DEPLOYMENT.md` | Install, configuration, recovery |
| `docs/OPERATOR_GUIDE.md`, `docs/MCP_GUIDE.md` | Day-to-day operation |
| `docs/FINAL_DEMO.md` | Repeatable demonstration script |
| `docs/GNS3_TOPOLOGY.md` | Live network topology |
| `docs/CI_CD.md` | Lint/type/test/build pipeline, image scanning, container publishing |
| `docs/SECURITY_CHECKLIST.md` | Security review: what was checked, results, accepted risks |
| `docs/SLO.md`, `docs/runbooks/` | Service levels, capacity, failure drills; one-page runbooks |
| `docs/PATH_TO_PRODUCTION.md` | What separates this prototype from a deployable product |
| `docs/PRODUCTION_PLAN.md` | The finish plan and its status |
| `docs/engineering/` | Milestone design notes and individual scenario/session reports (engineering history) |
| `docs/archive/` | Superseded status snapshots, kept for history only |

## Safety & integrity

All activity happens inside the isolated lab. Secrets live under `~/.config/afw/`
and are never committed to Git. Synthetic fixtures are used only to test software
correctness and are never cited as research results — every experiment row records
whether it came from a synthetic demo or a real captured lab run.
