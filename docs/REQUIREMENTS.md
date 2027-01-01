# Requirements, how each is checked, and the latest results

These are the requirements the owner stated over the whole project, written as criteria that a
command can judge. **One command runs them against the live controller:**

```bash
# read-only checks, quality gates, and the real dashboard in Chromium (changes nothing)
uv run --with playwright python scripts/verify_requirements.py --browser

# plus the sanctioned live sequence (changes mode, runs ONE demo attack, one China policy;
# restores monitor mode and revokes the policy in a finally block, even on failure)
uv run --with playwright python scripts/verify_requirements.py --browser --live-demo

# add the slow gates: full pytest and the live-lab tests (about 10 minutes)
uv run --with playwright python scripts/verify_requirements.py --browser --live-demo --full
```

Output: `PASS` / `FAIL` / `NOT_RUN` per criterion and per requirement, a stored
`artifacts/evidence/requirements-<timestamp>/report.json` (every criterion, its evidence string,
its timestamp, and the timed steps of the live sequence) and screenshots next to it. Exit code 1
if anything FAILs, 2 if `--live-demo` was asked but the lab was not idle (nothing was touched).
A requirement is PASS only if every one of its criteria passed; a criterion that was not run in
this invocation shows as NOT_RUN and is never counted as a pass.

The live sequence refuses to start unless the lab is idle (monitor mode, no demo scenario running,
no active policy, telemetry healthy, USR01 reaches the WAF). It uses only the allow-listed demo
trigger, the existing API and the MCP tools, and runs one scenario at a time.

## The requirements and their acceptance criteria

| Req | What was asked | Criteria (ids are the ones the script prints) | Evidence |
|---|---|---|---|
| **R1** | The whole presentation runs from the dashboard; never leave it | R1.1 served over verified HTTPS with CSP `script-src 'self'`; R1.2 static test (no CDN, no inline script, documented endpoints only, vendored hashes); R1.3 the *served* dashboard code has a control for every demo step (mode, attack, device checks, China block/revoke, diagnostics); R1.4 in a real browser: presenter view, 3 mode buttons, 5 attack buttons; R1.5 mode switch works from the dashboard control; R1.6 nothing in the whole browser session left the controller origin | `tests/unit/test_dashboard_static.py`, report.json, `docs/figures/req-*` |
| **R2** | Start any of eleven attacks (four injections, three kinds of password guessing, two scans, content discovery, scraping) from the dashboard and watch it live in the topology | R2.1 seven devices in the topology; R2.2 launcher offers exactly the sanctioned scenarios; R2.3 topology renders as SVG nodes; R2.4 the attack starts from the launcher click; R2.5 packets and hot links animate while it runs | report.json, `req-r2-attack-in-topology.png` |
| **R3** | See exactly how the AI knows it is an attack: evidence, drivers, corroboration, why the validator allowed or refused, what was learned | R3.1 policy explanation has what happened / why suspicious / drivers / model / response / enforcement / legitimate traffic; R3.2 each reason has category, code, points, plain detail; R3.3 assessments expose evidence, corroborating and discounted categories; R3.4 shadow learning and the adaptation monitor are exposed; R3.5 the live AI action is explained; R3.6 the case file on the page shows the attacker and why | `/api/policies/{id}/explain`, `req-r3-case-file-ai-enforced.png` |
| **R4** | It must not only monitor: in the demo the AI enforces by itself (auto, bounded, verified, expiring) while legitimate users are unaffected; back to monitor afterwards | R4.1 mode auto via the guarded `/api/mode`; R4.2 an AI-origin action applied, read back on the device and traffic-verified; R4.3 every AI action is an auto kind within 300 s; R4.4 only the attacker restricted, USR01 still reaches the WAF while it is in force; R4.5 expired by itself (`enforced -> expiring -> expired`); R4.6 USR01 unaffected afterwards; R4.7 monitor mode restored | report.json, policy history, `req-r4-*.png` |
| **R5** | Click a device for its GUI/access and real access checks; tell the firewall through MCP to block China, see it really blocked, then revoke and see it work | R5.1 checks available from USR01 and ATK01; R5.2 real GeoIP data fresh, FW01 enforcement enabled; R5.3 China preview lists real networks; R5.4 MCP exposes `country_policy`, `unblock`, `geo_preview`; R5.5 clicking USR01 opens its panel; R5.6 precondition: China and control both reachable; R5.7 requested through MCP (origin `mcp`); R5.8 FW01 table read-back confirms; R5.9 probe from USR01 to China FAILS; R5.10 control target still works; R5.11 after revoke the China target works again | report.json, `req-r5-*.png`, `tests/lab/test_geo_enforcement_lab.py`, `tests/lab/test_mcp_lab.py` |
| **R6** | Reuse existing projects; vendored, pinned, licence-checked | R6.1 vendored library has version, sha256 and licence file; R6.2 reuse decision table documented; R6.3 no external URL in the dashboard sources | `src/afw/dashboard/static/vendor/VENDOR.md`, `docs/FINAL_DEMO.md` |
| **R7** | Award-level quality: reliable, fast, optimized, hard-tested, honest | R7.1 ruff clean; R7.2 format clean; R7.3 mypy clean; R7.4 full pytest (`--full`); R7.5 live-lab tests (`--full`); R7.6 p95 of every polled endpoint is at most 100 ms; R7.7 responses are gzip-compressed; R7.8 dashboard renders within 3 s; R7.9 no console or page errors in the whole browser session | report.json |
| **R8** | A defined finish line: measured gates with evidence | R8.1 every gate in `AWARD_READINESS.md` has a PASS/FAIL/NOT_RUN/OPEN status; R8.2 every evidence file it cites exists; R8.3 thresholds pre-declared and requirements written | `docs/AWARD_READINESS.md`, `docs/engineering/AWARD_EXPERIMENTS.md` |
| **R9** | A repeatable 5-minute demo that works every time | R9.1 the sequence is written down; R9.2 the whole live sequence takes at most 300 s; R9.3 it completes with every criterion passing. Repeatability is shown by two consecutive runs below | `docs/FINAL_DEMO.md`, the run table below |

R8 judges that the finish line is *defined and honest*, not that every gate passes: gates that fail
(for example D1/D2 for `net-ssh-guessing`, structural) or need people (G1, G2) are shown as such in
`AWARD_READINESS.md`, and this check fails only if a status or its evidence is missing.

## Results

Two consecutive runs on 2026-12-14 against the live lab, each with the real dashboard in Chromium,
the AI in auto mode, the MCP China block, and a fresh attacker address. Stored reports:
`artifacts/evidence/requirements-2026-12-14-run1/report.json` (started 2026-12-14T10:07:00Z, with `--full`:
full pytest and the live-lab tests) and `.../requirements-2026-12-14-run2/report.json` (started
2026-12-14T10:19:37Z; run without `--full`, so R7.4/R7.5 are not repeated there and R7 shows NOT_RUN in that column).

| Req | Requirement | Run 1 | Run 2 |
|---|---|---|---|
| R1 | Whole presentation from the dashboard | **PASS** (7/7) | **PASS** (7/7) |
| R2 | Attack from the dashboard, watched live in the topology | **PASS** (5/5) | **PASS** (5/5) |
| R3 | How the AI knows it is an attack | **PASS** (6/6) | **PASS** (6/6) |
| R4 | AI enforces itself; legit users unaffected | **PASS** (7/7) | **PASS** (7/7) |
| R5 | Device click, access checks, MCP China block | **PASS** (11/11) | **PASS** (11/11) |
| R6 | Reuse, vendored, licence-checked | **PASS** (3/3) | **PASS** (3/3) |
| R7 | Award-level quality | **PASS** (9/9) | **NOT_RUN** (7/8) |
| R8 | Finish line with evidence | **PASS** (3/3) | **PASS** (3/3) |
| R9 | Repeatable 5-minute demo | **PASS** (3/3) | **PASS** (3/3) |

**Live sequence time (the whole thing, from "mode auto" to "monitor restored"):** run 1 198 s,
run 2 170 s, against a budget of 300 s. Timeline, run 1: AI enforced 12s -> AI action expired 136s -> China blocked and proven 168s -> China revoked and proven 196s -> restored 198s. Run 2: AI enforced 8s -> AI action expired 129s -> China blocked and proven 140s -> China revoked and proven 168s -> restored 170s.
Screenshots of both runs are stored beside the reports (`req-*.png`); the ones used in the write-up
are in `docs/figures/req-*`.

### What the runs found, and what was changed because of it

These were real failures found by running the requirements, each fixed at the root cause (and
re-run) rather than worked around:

1. **The dashboard's Abort left the attacker VM powered off.** Abort is the ADR-046 kill switch and
   stops ATK01 itself; nothing started it again, so the next dashboard attack "completed" in seconds
   with no attack traffic and the AI had nothing to react to. The orphaned runner also kept going and
   overwrote the demo state ("capturing" / "done") minutes later. Fix, host side only (the kill switch is
   untouched): `scripts/demo_control.sh` abort now stops the orphaned runner and boots ATK01 again in
   the background; `scripts/demo_attack.sh` starts ATK01 if needed and waits until it answers before the
   run begins. Test: `test_demo_scripts_keep_the_attacker_usable_after_the_kill_switch`. Criterion R1.7/R1.8.
2. **A second demo by the same attacker behaved differently from the first, by design.** The controller
   remembers an attacker (`prior_activity`, 900 s half-life): on the repeat, the score went 55 -> 70, the
   AI chose an escalated 480 s `source_block`, and the validator, correctly, held it for human approval
   because auto mode is limited to 300 s. No rule was changed. Instead each demo run now attacks from a
   fresh address in 10.77.10.100-199 (a /32 route to the WAF with a preferred source on ATK01; tools
   unchanged), like the fresh benign addresses already used per run. Both runs above show the AI acting
   on its own (`rate_limit`, 120 s) on 10.77.10.102 and .103.
3. **The verifier itself:** the `watch` policy (observation only, 10 min) is not an enforcement action
   and is not held to the 300 s bound; the "demo ended, back to monitor?" dialog and the Abort
   confirmation dialog are now handled; ATK01 not answering refuses the run instead of producing a
   silent no-attack run.

### Honest limits

- **Back-to-back runs need ATK01 to reboot.** After Abort the attacker VM takes about 2 to 5 minutes to
  boot (measured 2 min and 5 min on this loaded host). One demo is about 3 minutes; a second demo started
  straight afterwards waits for ATK01 (the runner and the verifier both wait automatically, and the
  dashboard shows "starting").
- **A repeat attack by the same address is escalated, and the longer block needs approval.** Until someone approves it, the
  address gets the 300 s block the AI may apply alone (ADR-057). The 5-minute demo avoids this with a fresh address.
- The thresholds in R7.6 (100 ms) and R7.8 (3 s) are this project's own; they are not an external standard.
- R8 passes when every gate has a status and its evidence file exists. It does not say every gate passes:
  2 FAIL and 2 OPEN gates are listed in `AWARD_READINESS.md` (18 gate rows: 13 PASS, 2 FAIL, 2 OPEN, one
  descriptive-only).
- The live runs prove the full sequence on one scenario (SQL injection). The six attacks added on
  2026-12-31 were each run live once (`engineering/DEMO_ATTACKS.md`); password guessing, port scan, content
  discovery and SSH guessing are covered by the earlier scorecard evidence in `AWARD_READINESS.md`.

