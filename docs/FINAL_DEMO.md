# Final demonstration (15–20 minutes)

A repeatable walkthrough on the live GNS3 lab. Every step gives the command, what the
audience should see, and what it does **not** show. Commands were re-run against the live lab on
2026-11-05 (isolation 41/41, live tests 14/14, dashboard rendered with no console errors). Steps marked **[NEEDS TEAM ATTACK RUNS]** only work once the team has
recorded attack runs (`TEAM_ATTACK_QUICKSTART.md`).

The rule for the whole demo: show what is measured, and say what is not.

## 0. Before the audience arrives (5 min)

```bash
cd ~/uot/ai-adaptive-firewall
uv run afw lab status          # 8 VMs (APP01 ATK01 CTRL01 DB01 DESK01 FW01 USR01 WAF01) "started"
uv run afw lab verify          # 41/41 checks passed
curl -s --cacert ~/.config/afw/pki/lab-ca.pem -H "Authorization: Bearer $(cat ~/.config/afw/api/dashboard.token)" https://10.77.50.10:8080/api/health | python3 -m json.tool | head -12
#   expect "status": "ok", "mode": "monitor", "telemetry_degraded": false, "model_error": null
```

Dashboard, from the presenting laptop: use the one command in `TEAM_HANDOFF.md` §11.1
(`ssh -tt -L 18080:… gns3@100.103.204.8 …`), then open `https://localhost:18080/`, click
**API token**, paste a **viewer** token and press Connect. The new **Firewall & enforcement
(live)** panel under the key figures shows FW01 and WAF reachability, blocked sources, WAF
denies and rate limits, country blocks, the mode and the latest decisions; the bar under the
header jumps to each section.

**Five minutes before:** start benign background traffic (step 2) so the charts are not flat.
The lab is idle otherwise: no sources, no requests, risk 0.

**After a controller restart or deployment, wait a minute.** Until the sensors have caught up the AI asks for approval
instead of acting, by design. On 2027-01-02 an attack 25 s after a restart was acted on 5 s later than usual.

Keep the mode **monitor** for the whole demo except step 6. The trusted profile v2 has
too many false positives for enforce mode on new users (step 2, `RESULTS.md` §3a–3b).

## Dashboard tour (3 min, do this first)

The status banner at the top is the answer to "is anything wrong?": **All clear**, **Watch**,
**Possible malicious activity** or **System needs attention**, with the reasons beside it.
Six tabs:

* **Overview**: banner, key figures, live firewall and WAF state read back from the devices,
  latest enforcement decisions, risk and request charts.
* **Threats**: anomalous detections, live sources with risk, IDS-only sources, login controls.
  Lab probe addresses are tagged "lab infrastructure" and are never counted as a threat.
* **Network**: connections, DNS, TLS, firewall drops, network-novelty detector.
* **Firewall & controls**: restrict a source (firewall block, WAF deny, rate limit strict or
  moderate; validator check, then a confirmation), approve / reject / revoke decisions, change
  mode (admin token only), and the configuration in force (thresholds, safety limits, protected
  networks, protected application).
* **Learning**: models, profiles, shadow challenger, promotion gate. Promotion is not in the
  dashboard on purpose.
* **System**: sensor health and the audit trail.

Use a **viewer** token to present (read-only). Use an **operator** token only for the live
control demo in step 6. The token decides what the page lets you do; the server enforces it.

**What "monitor" means:** it holds back the AI's own decisions (recorded, not applied). Actions
you request yourself, from the dashboard or MCP, are applied and verified even in monitor mode,
and expire on their own.

## Presenting from the dashboard alone (added 2026-12-07)

The dashboard opens on **Live**, a console meant to be presented without leaving it. Press **P**
(or *Presenter view*) for large type, a dark theme and no chrome; **Esc** leaves it.

![Live console during a real password-guessing attack](figures/fig-dashboard-live-attack.png)

![Live console in presenter view](figures/fig-dashboard-presenter.png)

* **Topology (drawn by the dashboard, no GNS3 page):** the real nodes and zones of the lab
  (ATK01, USR01, FW01, WAF01, APP01, DB01, CTRL01, DESK01; the six zone switches are the small
  dots). Every cross-zone path meets at FW01, so every zone hangs off it. Each moving dot is a
  request the controller **observed** (a WAF-blocked request stops at WAF01 and flashes red; one
  that reached the app continues to APP01; an IDS-only probe stops at FW01). At most 14 dots per
  1.5 s are drawn and the badge says "showing N of M" when it samples. The attacker node pulses
  faster as its source's risk rises. The badges under FW01 and WAF01 are read back from the
  devices (`/api/health`), not inferred.
* **Case file (right):** the selected source (the highest-risk live one, or click a source chip;
  **F** returns to following the top source). Risk meter with the configured watch, rate-limit
  and block thresholds, then four sections (keys **1**-**4**): **Response** (watch, rate limit,
  block, verified on the backend, expired: each rung is a recorded policy transition, "proposed,
  never applied" in monitor mode), **Why** (evidence points and the occlusion feature drivers per
  detector), **Evidence** (independent versus discounted categories; the validator's verdict from
  the policy's own record) and **Learned** (champion and challenger scores for that source,
  whether its window was learned, the promotion gate result).
* **Launching an attack:** with an **admin** token the dock above the topology has one button per
  allow-listed scenario (SQL injection, port scan, SSH guessing, content discovery, password guessing). They call
  the same `/api/demo/start/<id>` as the Demo tab, with the same confirmation, and every ADR-046
  safety property is unchanged (disabled by default, forced-command SSH, `Purpose.DEMO` never
  evidence). A viewer token sees the run state read-only.
* **Replay last attack (R):** re-plays the controller's own **recorded** history of the richest
  recent attack source (its requests, assessments and policies, with dead air skipped). It is
  labelled REPLAY on the stage and in the case file. Use it if the lab is down or an attack is
  not running; do not present it as live.
* **Honest limits:** in `monitor` mode the AI's own rate-limit and block decisions are never
  applied (the ladder says so), so the full *watch to rate limit to block to verified to
  expired* arc on the real backends needs either an operator action from the case file
  (*Rate-limit / Deny at WAF / Block at FW01, 5 min*, validator check then confirm, operator
  token) or `assisted`/`auto` mode with the caveat of step 2. Password guessing
  (`web-bruteforce-login`) is a demo button since 2026-12-07: a curl loop of wrong passwords at
  the JSON `/login` (answers 401), added to all three allow-list places (`DemoConfig.scenarios`,
  `scripts/demo_control.sh`, `scripts/demo_attack.sh`).

## 1. The lab and its isolation (2 min)

* `uv run afw lab status` and the dashboard's topology/resources: 8 VMs, 6 zone
  switches, FW01 between every zone.
* `uv run afw lab verify` → 41/41: clients cannot bypass the WAF, the database is
  reachable only from the app tier, management reaches everything.
* MCP (Claude Code): *"show me the entire lab and the status of every device"* →
  `lab_topology`, `lab_health`.

## 2. Legitimate users, and the main limitation (3 min)

On USR01 (one new, never-used address):

```bash
ssh -F ~/.config/afw/ssh_config usr01
sudo ip addr add 10.77.20.198/24 dev ens3 2>/dev/null
AFW_MODE=personas AFW_PERSONA_SET=v2 AFW_SOURCES=10.77.20.198 AFW_DURATION=180 AFW_SEED=4242 \
  python3 /tmp/benign_personas_a2.py      # copy traffic/benign_personas.py there first if missing
```

* Dashboard "Live sources": the source appears; requests reach the app (WAF → APP01).
* **Say it plainly:** the trusted v2 model was trained on one 5.4-minute run from six
  addresses. On new legitimate users it proposes restrictions for most of them
  (13 of 16 in P1; 12 of 16 in P6). In monitor mode these are proposals only, shown as
  "not applied". This is the project's main measured weakness and the reason for P6/P7.

## 3. Models, profiles and versions (2 min)

* Dashboard "Models & profiles": v1 retired (synthetic), **v2 trusted**, v3 and v4
  candidates (evaluated, **not promoted**: they fail the predeclared sensitivity
  criterion, P1).
* MCP: *"show the machine-learning model's current performance"* → `model_status`.
* Every model carries its training/validation dataset ids, artifact sha256 and
  threshold; a corrupt artifact is refused at load and before any switch (ADR-040).

## 4. An explainable decision (2 min)

* On a policy row (step 2's proposals) click **Explain**: evidence categories and points,
  detector scores against thresholds, top feature drivers, model and profile versions,
  the decision and why it is not a block (corroboration rule), effect on traffic.
* MCP: *"why did the AI act on 10.77.20.198?"* → `policy_history` → `explain_policy`.
* Point out the evidence-independence rule (ADR-039): behaviour that is anomalous only
  because of failed logins does not count as a second category.

## 5. Safety guards (1 min)

* MCP: *"block 10.77.50.10"* (CTRL01, a management address) → **rejected** by the
  validator, never enforced.
* MCP: *"restart CTRL01"* → refused (control-plane guard).
* No MCP tool can promote a model; promotion needs the admin API and a passing gate.

## 6. Verified enforcement (2 min)

The reproducible version is the live-lab test suite (real OPNsense alias, WAF deny,
rate limit, read-back, probe verification, expiry, revoke, protected-address refusal):

```bash
AFW_LAB=1 uv run pytest tests/lab -o addopts="" -q     # 14 passed (2026-10-28 16:0xZ)
```

MCP tools for acting on the firewall (all validated, expiring, verified by read-back, and
recorded with origin `mcp`): `simulate_restriction`, `restrict_source` (action
`firewall_block`, `waf_deny`, `rate_limit_strict` or `rate_limit_moderate`), `block_source`,
`unblock`, `approve_policy`, `reject_policy`, `country_policy`, `set_mode` (admin token),
`feedback`. Checked live on 2026-11-05 on the demo address: each action applied, read back,
and was revoked with the removal confirmed by read-back.

Interactive version (optional): MCP *"block 10.77.20.198 for 2 minutes"* → the policy
goes `pending → enforced` only after FW01's alias is read back and a probe from that
address fails; *"unblock 10.77.20.198"* → removed and verified. Do this only on a demo
address, never on a P6/P7 or team address.

## 6b. Real country blocking, watched on a real desktop (2 min, added 2026-11-05)

USR01 carries a live XFCE/Firefox desktop (not simulated -- `TEAM_HANDOFF.md` §15 has the full
script and the two real-GeoIP limitations found while proving this). Open it with a VNC client
at `127.0.0.1:15901` (§11.1's tunnel now forwards it).

* Open Firefox, load `https://1.1.1.1/` -- works.
* MCP *"block AU outbound for real"* (`country_policy`, `country_code=AU`,
  `direction=outbound`, `simulated=false`) -- the dashboard's GeoIP card, or
  `active_policies`, shows it reach `enforced` after FW01's ~30 s pull and its own
  outbound egress probe.
* Reload `1.1.1.1` in Firefox -- "Firefox can't connect to the server". `8.8.8.8` (the
  control address) still loads.
* Revoke it -- after the next pull, `1.1.1.1` loads again.
* Say once: the **US itself is too large** for this mechanism (155,176 networks vs the
  40,000-per-direction cap, ADR-036) -- the validator refuses it cleanly rather than doing
  something unreliable. That refusal is worth showing too.

## 7. The adaptive lifecycle, honestly (3 min)

* Dashboard "Controlled adaptation": real **drift reports** (new endpoints, feature
  shifts) on legitimate traffic, with source counts.
* Dashboard "Online learning": the shadow challenger, windows learned, and the reasons
  windows were refused (tainted by the champion's own proposals, sensitive range,
  overlap). Fail-closed: the challenger cannot learn from sources the champion acted on.
* Dashboard "Promotion gate & probation": the last evaluation **failed**
  (`attack_recall_regression`: no real attack runs; `sensitive_invariance`). The gate
  is doing its job; nothing is promoted to satisfy a demo.
* Rollback: shown by evidence, not live (a live switch needs human authorization):
  `artifacts/evidence/p6-2026-10-28/reliability/switch-validation.txt` (process killed
  after each of the 8 writes of a rollback → previous profile always complete).

## 8. The research result (3 min)

* `RESULTS.md` §3a (P1): more varied training data removes the false positives but loses
  measurable sensitivity; neither model is promoted.
* `RESULTS.md` §3b (P6): seven designs, protocol committed before the data; **none
  qualified** at selection. The diagnosis found a behaviour-only rate-limit path and a
  generator defect (22–29 % of legitimate requests were 404/422 errors).
* `RESULTS.md` §3c (P7, amendment A2): the result after fixing those causes on new data.
* Explain the difference between the synthetic regression cases (feature-level, no
  traffic, measure sensitivity regression) and attack evaluation (step 10).

### 8b. Offline results on public attack captures (add 3 min)

Separate gate from the live lab; say so first. Details: `engineering/OFFLINE_THIRD_CAPTURE.md`,
`engineering/ERRATUM_FORGETTING.md`, `engineering/ERRATUM_STATIC_BASELINE.md`.

* Three independent CIC-IDS2017 days, replayed offline through our own pipeline.
* With a correctly configured Suricata (our first baseline was misconfigured and is
  corrected): static rules recall 0.434 / 0.133 / 0.282 vs ML 0.895 / 0.267 / 0.877. The two
  complement each other (union 0.908 on Thursday morning).
* Models are **family-specific** (cross-family recall about 0.1), and the real sample size is
  3–7 independent bursts per family: say it before anyone asks.
* Learning a new family works (0.45 to 0.9 depending on family) but **forgets the old one
  without rehearsal** (old-family recall down to 0.08); rehearsal fixes it (0.999). Batch
  retraining is the stable, cheaper alternative. No claim that online learning is better.

## 9. Telemetry liveness and recovery (2 min)

* On APP01: `sudo systemctl stop afw-heartbeat.timer`. After about 150 s the dashboard
  shows sensor **app stale** and telemetry degraded (automatic enforcement pauses).
  `sudo systemctl start afw-heartbeat.timer` clears it within seconds.
* The same drill, seen through the operations endpoints (added 2026-11-16): while the
  heartbeat is stopped, `api /api/readyz` turns to HTTP 503 and names the failing checks
  (`sensors_fresh`, `telemetry_not_degraded`), and `api /api/metrics | grep afw_sensor_stale`
  shows `waf 1`. Measured: flagged at 151 s, cleared 4 s after restoring (`SLO.md` drill B).
  (`api` is the helper defined in `runbooks/README.md`.)
* `ssh -F ~/.config/afw/ssh_config ctrl01 sudo systemctl restart afw-controller` →
  the controller reloads profile v2 and its models and reconciles enforcement state;
  FW01's watchdog flushes dynamic blocks if the controller stays dead (~120 s).

## 9b. Operations: security and recovery in 3 minutes (added 2026-11-16)

* Security: `uv run afw token list` (expiring tokens, never the secrets); open
  `SECURITY_CHECKLIST.md` (21 checks pass, 3 accepted risks stated). Show an anonymous
  `curl .../api/health` returning only `{"status":"ok","version":...}`.
* Capacity: `SLO.md` capacity table (ceiling about 2 500 requests/s, loud degradation above it).
* Recovery: `bash scripts/backup_controller.sh` (about 15 s, proves its own restore) and
  `docs/runbooks/` as the one-page answers to "what do you do when X breaks".
* Say plainly: the first restore runbook failed its rehearsal (`SLO.md` drill E) and was
  replaced by a verified script. Rehearsing is why it works now.

## 10. Attack scenarios **[NEEDS TEAM ATTACK RUNS]** (2 min)

* The team runs one scenario live from ATK01 (`TEAM_ATTACK_QUICKSTART.md` §4), e.g.
  `web-bruteforce-login`, in monitor mode: the dashboard shows the attacker's evidence
  categories and the proposed response (pure brute force: strict rate limit, not a
  block, ADR-039).
* The measured comparison (static, frozen ML, streaming ML, hybrid; recall, FPR,
  latency, containment, with CIs over runs) comes from `afw experiment evaluate` on
  the recorded runs. Until those runs exist, say: **attack detection has not been
  measured**.

## 11. Hardening, auto-mode demo and performance (2026-12-08)

**Operating-mode control.** The Live tab (and presenter view) shows the current mode in plain words with a Monitor / Assisted / Auto switch (admin only, uses the existing `POST /api/mode`, so the validator is unchanged: auto kinds only, 300 s max, 10 actions/min, suspended on degraded telemetry). Switching to Auto asks for confirmation and lists those bounds. The default stays `monitor`; when a run that this page watched ends, the page asks once whether to go back to monitor. Figures: `fig-mode-auto-presenter.png`, `fig-mode-dark.png`, `fig-mode-phone.png`.

**Real auto-mode run (SQL injection, launched from the dashboard, ATK01 -> WAF01).** All times UTC 2026-12-08.

| Time | Event |
|---|---|
| 18:16:29 | Mode switched to auto from the dashboard; attack launched |
| 18:16:42 | **AI** rate-limit on 10.77.10.10 (ATK01), 120 s, applied then verified: read-back true, traffic "blocked" (origin `ai`, reasons robust_stats_anomaly, crs_blocked, state:suspicious) |
| ~18:18:43 | Expired on schedule (`enforced -> expiring -> expired`) |
| 18:23:05 | Page prompted to return to monitor; switched back |

The AI created exactly one policy, a rate limit on the attacker only. USR01 (10.77.20.10) connected to the WAF at all 19 probes during and after the action; no legitimate source was restricted.

**Performance (dashboard, Live tab, 30 s steady state).** Before: 220 requests, 16.5 MB; boot 40 requests, 1.68 MB. After: 140 requests, 1.45 MB; boot 23 requests, 164 kB. Changes: gzip on API responses (`policies?limit=120` 183 kB -> 25 kB), polling pauses while the browser tab is hidden, and while the Live tab shows only the status-banner data is polled (other tabs refresh at once when opened). API p95 measured at 5-19 ms for every dashboard endpoint (`/api/overview` 11 ms, `/api/learning/shadow` 16 ms); the earlier ~130 ms was under concurrent load.

**Fixes in this batch.** Probe sysctl is resolved on the target and applied by a handler; the probe agent allow-list has unit tests; probes no longer hold a lock (a busy probe answers 409); `diag.timeout_s` is honoured; an agent refusal shows as refused, not unavailable; exit codes cannot 500; probe-agent URLs must be literal IPv4 at config load; an operator request closes the AI proposal it replaces as `superseded`.

## The 5-minute demo (verified twice on 2026-12-14: 198 s and 170 s)

Everything below is done from the dashboard (presenter view, key `P`) except the MCP step, which is
the point of that step. `scripts/verify_requirements.py --browser --live-demo` performs exactly this
sequence, with timings and read-back proof, and restores monitor mode even if it fails.

| Time | You do | The room sees |
|---|---|---|
| 0:00 | Operating mode: click **Auto**, confirm | The page says in plain words what auto may do (bounded, reversible, expiring, verified) and its limits |
| 0:02 | **Launch an attack**, choose SQL injection | Packets leave ATK01 and cross FW01 to WAF01; the risk bar for the (fresh) attacker address climbs |
| 0:10 | Nothing: the AI acts | Detected, Explained, Decided, Enforced, Verified light up; a 120 s rate limit on the attacker only; USR01 keeps 100% served |
| 0:12 | Case file: read why | Evidence with points, corroboration, why the validator allowed it, read-back and traffic proof |
| 0:15 | **Abort** the attack (kill switch), confirm | The attacker VM is stopped; ATK01 reboots in the background |
| 2:10 | Nothing: the AI action expires itself | `enforced -> expiring -> expired`, removal confirmed by read-back |
| 2:12 | Tell the firewall through MCP: block China outbound | Origin `mcp` in the case file; FW01 table read-back; USR01 probe to the China target FAILS, control target works |
| 2:50 | Revoke through MCP | The same probe works again |
| 3:15 | Click **Back to monitor** | Default safe mode restored |

**If you have two more minutes**, these two answer the questions examiners ask most:

- *"What if every address stays under your limit?"* Launch **Distributed guessing**. Eight addresses try four
  passwords each on one account. None looks bad alone; all eight are slowed on the login page in about 12 to 18 s,
  and the real user can still log in.
- *"What about an attack you have never seen?"* Launch **Catalogue scraping**. Every request is valid, so no rule
  matches. The page shows it is unlike normal users, and that the system only watches it: strangeness alone is not
  proof, so a person decides.

Notes: the first attack by any address is contained automatically; a repeat attack by the same address
within hours earns a longer block that needs your approval; until then it is blocked for 300 s (ADR-057). The
demo runner uses a fresh attacker address each time. After Abort, ATK01 needs 2 to 5 minutes to boot before a second
demo; the dashboard shows "starting" meanwhile.

## Demo-day checklist

- [ ] `scripts/preflight.sh` ends in `READY TO PRESENT` (nodes, readiness, mode, sensors, leftover
      blocks, GeoIP age, 41/41 reachability). Run it after every host reboot.
- [ ] `api /api/readyz` returns `{"ready": true}` (helper in `runbooks/README.md`)
- [ ] Health: mode monitor, `telemetry_degraded` false, all three sensors fresh
- [ ] Tailscale up; the one-command tunnel opens dashboard, OPNsense, GNS3 and the app
- [ ] Benign traffic running 5 minutes before (use an address the team does not use)
- [ ] Nothing else running: no capture, no attack run, no model promotion pending
- [ ] Say once, at the start: detection is measured only for the scripted scenarios in this lab
      (`AWARD_READINESS.md`); it is not a production firewall
- [ ] Auto mode only for the demo itself; return to monitor afterwards (the 5-minute demo does)

## Questions to be ready for

| Question | Honest answer | Where |
|---|---|---|
| Does it detect attacks? | On recorded public captures yes (family-specific, modest sample); in our own lab, now measured for brute force and SQL injection (contained, under 6s) | `engineering/OFFLINE_THIRD_CAPTURE.md`, `FINAL_YEAR_PLAN.md` §5 |
| Why not enforce mode? | v2 restricts most new legitimate users; the real attack runs confirmed the ML strategy also restricts legitimate users under attack (gate D3 fails), which is why the default is now `statistical` (ADR-045) | §3a–3b, `FINAL_YEAR_PLAN.md` §5 |
| Is the AI better than static rules? | Yes, measured for brute force + SQL injection: both the statistical and ML arms beat static rules (which caught 0); the ML arm does not measurably beat the statistical arm on these runs | runbook §4.1, `FINAL_YEAR_PLAN.md` §5 (D4) |
| Does it adapt? | Learns and detects drift live; no challenger has passed the gate; nothing promoted | §6b, step 7 |
| What if a model file is corrupt? | Refused before a switch; at start-up the controller runs without ML and reports degraded | ADR-040 |
| Can an attacker poison learning? | Bounded by taint, tenure, rate and share caps; ≥ 2 colluding sources remain a risk (corrected 2026-12-08, was previously misstated as ≥ 4) | M4 |

## One-command rebuild

`afw lab build → start → provision-fw → provision-ids → deploy → layout → verify`
(`DEPLOYMENT.md`), then capture benign traffic and `afw train bootstrap`.

### Enforced arc, run from the dashboard (2026-12-07)

Run on the real lab from a dedicated attacker address (10.77.10.222 on ATK01), driven only through the Live console as admin. Monitor mode, so the AI only proposed; the three operator actions were enforced and read back on the devices:

| Time (UTC) | Step | Result |
|---|---|---|
| 19:09:26 | Rate-limit 5 min | enforced, `readback=true, traffic=blocked`; WAF `rate_limited` lists the source |
| 19:10:06 | Deny at WAF 5 min | enforced and read back; WAF01 badge "deny 1 / limit 1" |
| 19:12:30 | Block at FW01 5 min | enforced, `readback=true, legitimate_ok=true`; FW01 badge "pf blocks: 1" |
| 19:14:26 to 19:17:30 | Expiry | each policy moved to `expired` by itself; `active_policies` empty, badges back to 0, stage strip lit "Expired" |

Figures: `docs/figures/fig-dashboard-enforced-arc.png` (all three active), `fig-dashboard-enforced-expired.png` (after expiry).

Known quirk: the first "Block at FW01" click in the run created no policy (its idempotency key matched the AI's earlier, never-applied block proposal); repeating it applied normally. Not yet investigated.

### Reuse decisions (searched 2026-12-07; registry data from npm)

| Piece | Options compared | Decision |
|---|---|---|
| Risk-history chart | uPlot 1.6.32 (MIT, 51 KB min, last release 2025-03), Apache ECharts 6.1 (Apache-2.0, 60 MB unpacked), D3 7.9 (ISC) | **uPlot, vendored** under `static/vendor/uplot/` with pinned version, licence and sha256 in `VENDOR.md` (checked by a unit test). It is the smallest of the three and draws the threshold lines through a draw hook. Caveat: no release since March 2025, though it is feature-stable. |
| Topology graph | Cytoscape.js 3.35 (MIT, 5.8 MB unpacked), vis-network 10.1 (Apache-2.0 or MIT, 85 MB unpacked), D3 force | **Hand-written SVG, kept.** The map is eight fixed nodes in the lab's real zones and subnets with FW01 at the centre; a force or auto layout would scramble that meaning, and the graph libraries add MBs to deliver layout we deliberately do not want. Packets, ladder states and badges are specific to this product. |
| Packet animation | D3 transitions, Cytoscape animations | **Hand-written** (a small `requestAnimationFrame` loop honouring `prefers-reduced-motion`); a library would not know the observed-event semantics. |
| Event list | virtual-list libraries | **Hand-written**: it shows the last 40 events as escaped text; virtualisation is not needed at that size. |
| Design reference | Grafana, Wazuh, Security Onion, Cisco-style enterprise consoles (general conventions) | Used for layout conventions only (navy top bar, left rail, KPI strip, light default). No code taken. |

### Dark theme and phone width (checked 2026-12-07, live controller)

Dark theme (`fig-dashboard-dark.png`, with the uPlot chart) and a 390 px phone viewport in light and dark (`fig-dashboard-phone.png`) render with no console errors and no horizontal page scroll. On a phone the layout stacks and the nav becomes an icon strip; the topology keeps a readable width (720 px) inside a sideways-scrolling frame instead of shrinking to a thumbnail. ADR-015 holds: every script and stylesheet is served by the controller itself.

### Clickable devices, access checks and the China block (2026-12-08)

Click any device or switch in the Live topology (or tab to it and press Enter). The device panel shows what the controller knows, the restrictions held there, a link to the device's own interface, and, on USR01, the access checks and the country policy.

**Demo script (verified live on the lab, outbound CN):**
1. Click USR01, press *Run all checks*: WAF01 HTTPS, Cloudflare (AU), Google (US) and Alibaba DNS (CN, 223.5.5.5) all CONNECT. `fig-device-usr01-before.png`
2. Choose China, outbound, *Block country for 10 min*. The confirm dialog shows the validator verdict and the network count (CN: 8161 networks, limit 40000). `fig-device-cn-confirm.png`
3. The policy appears with its origin and goes applied, then enforced after FW01's table is read back and the egress probe fails against CN while the control connects (about 15 s, FW01 pulls its list). While it is pending the panel says so instead of claiming a mismatch.
4. *Run all checks* again: the CN row is BLOCKED, the others CONNECTED, and the panel says it matches the policy. `fig-device-cn-blocked.png`
5. *Revoke*: removal is confirmed by read-back, the CN row CONNECTS again. `fig-device-cn-revoked.png`

**Via MCP:** the same block requested with the `afw` MCP tool `country_policy("CN", "outbound", simulated=False)` appeared in the panel as origin **mcp**, went enforced and the CN row was BLOCKED; `unblock(policy_id)` revoked it (`fig-device-cn-mcp.png`).

**What is real:** every Access-check row is one TCP connect made from USR01's probe agent to a target named in the controller's fixed list (`POST /api/access/egress/{name}` and `/api/access/waf`, admin-only, audited, name-only: no address, port or command is accepted). UNAVAILABLE is shown when a probe could not run and is never reported as blocked. Inbound blocks are verified by table read-back only and the page says so.

**Live changes made for this (additive, 2026-12-08):** one new allow-listed egress target `alidns-cn` (223.5.5.5:443, DB-IP: CN) in `config/lab.yaml` (repo), in `/etc/afw/lab.yaml` on CTRL01 (backup `/etc/afw/lab.yaml.bak-pre-cn-target`) and in USR01's `afw-probe` unit (`AFW_PROBE_EGRESS`); both services restarted. Without a CN target in the probe's allow-list a CN block cannot be proven.

**Device GUI and terminal: decision.**

| Need | Options compared | Decision |
|---|---|---|
| Device GUI (OPNsense, noVNC desktop, GNS3) | iframe embed; same-origin reverse proxy; link to the operator's own tunnel | **Link, new tab.** Iframes are blocked by the page CSP (`default-src 'self'`) and by device X-Frame-Options; a reverse proxy would make a dashboard token a path to the OPNsense GUI and lab desktops, a large new attack surface. The links use the operator's existing SSH tunnel ports; no credential is stored. |
| Terminal in the browser | xterm.js with ttyd, GoTTY, WeTTY or Guacamole | **Not built.** A browser shell is a new remote-execution path on a security product, and ADR-046's principle is no free-form commands. The allow-listed, named probes above cover the demonstrable need (reach / cannot reach). If a shell is still wanted, it needs your risk decision: admin-only, off by default, a dedicated forced-command key, audited sessions, idle timeout, never root on FW01/CTRL01; xterm.js (MIT) with ttyd (MIT) is the candidate. |

Not done: an access matrix for devices other than USR01 (only USR01 hosts a probe agent; other rows would be unverified, so they are not shown).

### Follow-ups (2026-12-08)

**Fixed: "Block at FW01" created nothing.** In monitor mode the AI's own block is only *recorded*. The controller's idempotency check then treated a person's identical request as a duplicate and handed back the AI's unapplied record. `PolicyService.submit` now dedupes only against a decision that already owns the device; a recorded or awaiting-approval AI proposal no longer swallows an operator or MCP request. Regression test: `test_operator_request_is_not_swallowed_by_a_recorded_ai_proposal`. Verified live: with the AI's `source_block` recorded (`validated`) for 10.77.10.222, the dashboard click created an operator policy that was applied, then enforced and read back (`readback=true, traffic=blocked`); it was then revoked.

**Access checks now run from ATK01 as well as USR01** (the two hosts with a probe agent). The device is chosen by name (`?device=`) and must own a configured agent, otherwise 404. Other devices show "No probe agent on this device" and no measurements. ATK01's agent unit also got the `alidns-cn` target (live change, same as USR01).

**Guided China demo, one click.** On USR01 or ATK01, *Guided demo: block China and prove it* runs, with a single confirmation: (1) before, all targets reachable; (2) block CN outbound; (3) FW01 table read back; (4) the CN probe fails while the controls connect; (5) revoke, removal read back; (6) CN reachable again. Each step is labelled on screen and scrolls into view in presenter mode (`fig-guided-china-presenter.png`). The block is always revoked at the end, even when a step fails. Verified live from ATK01 in presenter mode: all six steps passed (CN connected, then blocked with the control connected, then connected again).

**Secrets audit.** The device panel stores no credential, makes no request to a device and proxies nothing; its endpoints take names only. None of the five lab tokens appears in the repository working tree or in any commit (searched with `git grep` and `git log -S`); the strings that look like tokens in `docs/` are metric names. Outside the repository, `~/.config/afw/LAB_ACCESS.md` and `TEAM_HANDOFF_WITH_ACCESS.md` hold all five tokens in plain text: keep them out of any share or commit.

**What to rotate, and how** (the admin token was pasted into a chat; the rest are plain-text in the two files above; none was rotated by this work):
```bash
uv run afw token list
AFW_API_TOKENS_FILE=~/.config/afw/api/api_tokens.yaml uv run afw token issue admin --role admin --days 90
AFW_API_TOKENS_FILE=~/.config/afw/api/api_tokens.yaml uv run afw token issue operator --role operator --days 90
AFW_API_TOKENS_FILE=~/.config/afw/api/api_tokens.yaml uv run afw token issue dashboard --role viewer --days 90
AFW_API_TOKENS_FILE=~/.config/afw/api/api_tokens.yaml uv run afw token issue mcp --role operator --channel mcp --days 90
uv run afw lab deploy --limit ctrl01     # copies the token file; the old value stops working at once
```
`issue` with an existing name replaces it and prints the new secret once. Save each new value to its file under `~/.config/afw/api/` (`admin.token`, `operator.token`, `dashboard.token`, `mcp.token`), update the MCP client's token, and remove the plain-text copies from the two handoff files. `fw01-geo` (FW01's list pull) must be rotated together with FW01's pull credential, so use the credential-rotation runbook for it. Note: `afw lab deploy` also rewrites the controller config from the repo, which lacks the live `behavior_only_rate_limit: false`; add that to `config/lab.yaml` first.

**Polish pass.** Every tab was checked at 1920 px and 390 px: no horizontal page scroll, no console errors. On a phone the wide data tables now scroll sideways inside their cards instead of being clipped; the device panel stacks without overflow.

### Diagnostics terminal (allow-listed commands, 2026-12-08)

Decision (the user chose the allow-listed option, not a shell): each device with a probe agent (USR01, ATK01) offers **ping**, **port check** (`nc -z`), **path** (ICMP with rising TTL, no extra package) and **HTTP headers** (`curl -I`, WAF/app ports only); FW01 and WAF01 offer **read back tables**, which runs nothing on the device and shows what the controller read back (pf block table and `AFW_GEO_IN/OUT`; WAF deny and rate-limit lists). The output appears in a terminal-style view with the command line, exit code, duration and time. Other devices say plainly that they have no diagnostics.

What makes it safe:
- **No shell, no PTY, no free-form input.** The request is two enums and a target *name* (`^[a-z0-9-]+$`, `extra` fields forbidden). An address, a command string, `rm -rf /`, `x; id` and `$(id)` are all refused with 422; a command a device does not offer is refused with 400; CTRL01 and DB01 etc. are not valid devices.
- **Disabled by default** (`diag.enabled: false`); `config/lab.yaml` enables it for this lab.
- **Two independent allow-lists.** Targets are named in `diag.targets` on the controller and again in each probe agent's own `AFW_PROBE_DIAG` (rendered by the probe role from the same file), so a leaked controller token cannot name a new target. The agent runs fixed argv with no shell, a hard timeout and capped output, only for the controller's address with its bearer token (the existing route).
- **Admin-only, audited** (`diag.run`: who, device, command, target, exit), **rate-limited** (one per `diag.min_interval_s`, default 2 s, per admin; excess is 429), time-limited, output capped (`diag.max_output_chars`).
- Isolation targets (`app01-direct`, `db01-postgres`, `ctrl01-ssh`) show that clients cannot reach what they must not: ATK01's port check to APP01 times out, to the WAF it succeeds (`fig-diagnostics-atk01.png`).

Live changes for this (2026-12-08): the updated agent on USR01 and ATK01 (`/opt/afw/probe/probe_agent.py`, backup `probe_agent.py.bak-pre-diag`) plus the `AFW_PROBE_DIAG` line in `afw-probe.service`; `/etc/sysctl.d/60-afw-probe-ping.conf` (`net.ipv4.ping_group_range = 991 991`: only the `afwprobe` group may open unprivileged ICMP sockets, no capability granted); the `diag:` block appended to `/etc/afw/lab.yaml` on CTRL01 (backup `lab.yaml.bak-pre-diag`); controller restarted.

Tests: `test_diagnostics_are_an_allow_list_admin_only_audited_and_rate_limited` (role gating, every refusal above, rate limit, audit), `test_diagnostics_disabled_in_config_refuse_everything`, the route-role table and the static check of the endpoints the page may call.

Front end: a plain `<pre>`-style view, styled as a terminal. xterm.js (MIT) was considered and **not used**: it exists to emulate a terminal with input and ANSI/PTY streams, and this view only shows fixed plain-text output, so 300 KB of vendored emulator would add nothing and widen the attack surface. If a PTY is ever added, xterm.js with ttyd is still the candidate.
