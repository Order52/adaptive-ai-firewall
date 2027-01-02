# Threat model

Scope: the GNS3 lab and the AFW control plane. Trust boundaries and flows are in
`ARCHITECTURE.md` §3. Gaps and operational risks are in `SECURITY_AND_LIMITATIONS.md`.
For *why* this threat model looks the way it does — in plain language — see
`HOW_IT_WORKS.md` and `EXPLAIN_THIS_PROJECT.md`.

## 1. Assets

1. Availability and integrity of the protected application (APP01) and its data (DB01).
2. Legitimate users' access: false positives are a harm, not a free side effect.
3. The enforcement plane: FW01 rules and aliases, the WAF deny/rate lists.
4. The trusted models and profile, and the training data and ledger behind them.
5. The control plane: API, tokens, MCP, audit log, controller host and its secrets.

## 2. Adversaries

| Adversary | Position | Capability assumed |
|---|---|---|
| External client attacker | ATTACK or USERS zone | Arbitrary HTTP(S) to WAF01:443, scanning, many requests, slow attacks; may know the system design |
| Poisoner | One or more client sources over time | Sends benign-looking traffic to shift what the learner considers normal |
| Compromised sensor or spoofer | DMZ/APP host or any lab host | Sends forged syslog lines to the controller |
| Malicious or mistaken operator / AI agent | MGMT, API or MCP | Holds a token; may issue harmful policy requests (prompt injection into an AI operator included) |
| Out of scope | Hypervisor/host compromise, FW01 OS compromise, physical access, supply chain of OPNsense/CRS/River | One narrow, deliberate exception (ADR-046): CTRL01 can reach the GNS3 host over SSH, but only to run the fixed, forced `scripts/demo_control.sh` dispatcher (3 words: `start <scenario_id>`/`status`/`abort`); a leaked key still cannot run anything else on the host. This also required opening the host's own `ufw` for inbound SSH from CTRL01's single address (`10.77.50.10`) — previously only the LAN and Tailscale could reach the host's SSH at all |

## 3. Threats and mitigations

### 3.1 Network and application

| Threat | Mitigation | Residual |
|---|---|---|
| Bypass the WAF to reach APP/DB | FW01 pf: clients reach only WAF01:443; APP accepts WAF01 only; DB accepts APP01 only (37/37 isolation checks) | Lab clients have Internet egress (real-test mode) |
| Spoof client identity to frame a victim | Identity is the WAF's TCP peer; forged XFF / X-Request-ID overwritten (ADR-007) | — |
| Low-and-slow or distributed abuse | Per-window features plus WAF/auth evidence | Distributed guessing of one account is caught (ADR-052). One guess per address, and slow misuse outside login, stay an expected miss |
| Encrypted traffic hides payloads from IDS | IDS is supporting evidence only | IDS mostly sees scans and non-HTTPS traffic |

### 3.2 Enforcement

| Threat | Mitigation | Residual |
|---|---|---|
| Induce self-denial-of-service (get the controller to block itself, the WAF or the gateway) | Validator always refuses protected/management addresses; only client zones; bounded duration; never on IDS alone; at least two independent evidence categories (ADR-013/027) | — |
| Mass blocking through automation | Monitor/assisted/auto modes; auto rate limits; auto paused while evidence is degraded; max active policies | — |
| Stale blocks after controller death | FW01 watchdog flushes within about 120 s (ADR-009) | About 120 s window |
| Claimed-but-not-real enforcement | `enforced` only after device read-back and probe verification; ambiguous results stay `unknown` | — |
| Stolen controller firewall key | Least-privilege API user: alias membership and states only (ADR-017) | Attacker could still change block membership |

### 3.3 Models and learning

| Threat | Mitigation | Residual |
|---|---|---|
| Poisoning the online learner | Authenticated provenance only, taint, tenure, rate and share caps, quarantine with late evidence, sensitive-feature caps, similarity-based corroboration (ADR-028; M4 fix) | 2 or more colluding similar tenured sources can poison the shadow challenger (`artifacts/evidence/award-2026-12-08-hardtests/README.md`) |
| Promoting a degraded model | Gate with real-attack recall and sensitive invariance; human promotion; probation with automatic rollback (ADR-030) | Gate cannot pass without real attack runs |
| Evasion by mimicking the profile | Multiple evidence categories; WAF/CRS inline independent of ML | Mimicry of benign behaviour is not detectable by anomaly detection alone |
| Tampered model artifact | sha256 recorded and verified on load and promotion | Host compromise is out of scope |
| Over-claiming detection | Risk is an evidence score, not a probability; no attack metric is reported without real labelled runs; synthetic data is refused for evaluation | — |

### 3.4 Datasets and evidence

| Threat | Mitigation | Residual |
|---|---|---|
| Train/test leakage | Splits by whole run (`assert_disjoint`); thresholds from validation only; holdout disjointness checked by the gate | Single-run CIs describe source variation, not run variation |
| Mislabelled attack runs | M6 journal: named operator, exact run windows, attacker addresses validated against the ATTACK zone, manifests generated from the journal | Depends on the team following the procedure |
| Synthetic data cited as results | Synthetic generators labelled; `aggregate` and the gate refuse synthetic data | — |
| Demo-attack data cited as results | `Purpose.DEMO` and the `demo-trigger` operator marker are both checked by `is_demo()`; `aggregate`/`afw experiment evaluate`, `scorecard`, and `dataset_validation`'s `not_demo_evidence` all refuse it (ADR-046) | A bug in `is_demo()` itself is not independently checked by a second mechanism |
| Wrong geography | DB-IP database hash-verified, freshness reported, private space never mapped; real-country policies human-only, size-bounded, read back and (outbound) probe-verified; FW01 pulls hash-checked lists only while the controller is alive (ADR-036) | Database accuracy is DB-IP's |

### 3.5 Telemetry

| Threat | Mitigation | Residual |
|---|---|---|
| Forged sensor lines | mTLS with client CN mapped to role; a sensor may only send its own kind (ADR-029) | FW01's watchdog heartbeats over the `ids` channel only while Suricata runs (ADR-037); it proves the process and the feed are alive, not that Suricata inspects correctly |
| Replayed lines inflating evidence | Request-id UNIQUE; content-hash IDS ids (ADR-031) | — |
| Silencing a sensor | Heartbeat staleness at 150 s marks evidence degraded and pauses automation | WAF01/APP01: none in test (RELP, ADR-038). FW01 IDS feed: lines written into a dead session (about 100 s) are lost |

### 3.6 MCP and control plane

| Threat | Mitigation | Residual |
|---|---|---|
| AI agent / prompt injection issues harmful actions | MCP tokens are channel `mcp`, operator role at most; every mutation goes through the same validator and audit; no shell tool; no promotion tool; `restart_node CTRL01` refused | An operator-role agent can still request (validated) blocks |
| The chat's model misunderstands, or is misled by text in the conversation | It has no tool that changes anything; a card shows the checked action and a person confirms it with their own token; several cards need several clicks; attacker-controlled text is not in its tool results (`test_assistant.py`) | A person who confirms without reading. Text they paste in themselves can still produce a wrong card |
| Token theft | Tokens stored hashed server-side; role-scoped; API reachable from MGMT only | HTTPS with a lab-CA certificate (ADR-023); a stolen token is still usable from MGMT until revoked |
| Repudiation | Audit log for every policy, promotion, rollback, mode change and feedback item | Hash-chained (ADR-053), but stored on the controller host: a full rewrite shows only against a backup |
| Secret leakage via Git | Secrets only in `~/.config/afw/`; evidence scanned before commit | — |
| Demo-trigger key leaked or misused | `authorized_keys` forced `command=` to `scripts/demo_control.sh` only (`restrict,no-pty,no-X11-forwarding,no-agent-forwarding,no-port-forwarding`); scenario allow-list checked independently in `DemoConfig.scenarios`, `demo_control.sh`, and `demo_attack.sh`; `demo.enabled` defaults to `false` in code (`src/afw/config.py`), and is **set `true` in this lab's own deployed `config/lab.yaml`** since its forced-command key is installed; admin role required to start/abort (ADR-046) | A leaked key can still start/abort demo runs (real, if noisy, traffic against ATK01/WAF01) until revoked from the host's `authorized_keys` |
