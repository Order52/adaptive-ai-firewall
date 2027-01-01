# Team attack-run session, 2026-12-06

Run by the project owner's Claude Code session, following `docs/TEAM_ATTACK_QUICKSTART.md` and
`docs/engineering/P3_TEAM_ATTACK_RUNBOOK.md` exactly: tools from ATK01 only, against WAF01 only,
via `afw scenario begin/mark/end`, captured and validated with `afw dataset capture/validate`.
Lab was in **monitor mode** throughout (no automatic enforcement); every decision below is a
proposal that validated but was never applied.

## Runs performed this session

| Run ID | Scenario | Tool | Dataset | Duration | `dataset validate` |
|---|---|---|---|---|---|
| run-e0302ae371e5 | web-sqli-probe | sqlmap 1.8.4 (level 1/risk 1, then level 5/risk 3 + tamper=space2comment, --ignore-code=403) | `atk-sqli-20261206-2` (34 950 obs) | 18:05:41–18:10:46 | 0 FAIL; WARN provenance 20649/34950 (WAF-blocked, never reached app); WARN benign_users_unseen (.212/.213 also in `atk-bruteforce-20261107-validation`) |
| run-89a0510fa1ae | net-portscan | nmap 7.94 (`-sS` then `-sV`, ports 443/22/80/3306) | `atk-portscan-20261206-2` (60 obs, 4 IDS alerts) | 18:17:15–18:17:59 | 0 FAIL; WARN provenance 3/60 |
| run-03870f912a90 | net-ssh-guessing | hydra 9.5 (ssh, timed out — FW01 drops it) + 40 raw TCP connect attempts to :22 | `atk-sshguess-20261206-2` (112 obs, 5 IDS alerts) | 18:18:03–18:19:42 | 0 FAIL; WARN labelled_sources_observed (ATK01 has no HTTP observation — **expected**, FW01 blocks :22 before the app) |
| run-281a3c9ceea6 | web-content-discovery (**variant**, introduction was `atk-contentdisc-20261126-1`) | ffuf 2.x, `/home/afw/wordlists/content/common.txt` (4 751 words), `-mc all` | `atk-contentdisc-20261206-2` (4 904 obs) | 18:43:23–18:46:20 | 0 FAIL; WARN provenance 4752/4904 (every fuzzed path WAF-blocked 403, never reached app) |

Benign background: fresh, never-reused addresses per run (`.212/.213`, then `.214/.215`, then
`.216/.217`), `traffic/benign_personas.py` v2 persona set, via USR01, per the runbook.
`afw scenario watchdog` ran during every active window.

## What the dashboard/API showed live

- **SQLi run:** 10.77.10.10 reached **risk 25 (low)**, behaviour-only (`robust_stats` z≈458 on
  `req_rate`), then after heavier traffic the WAF's own evidence joined and a
  **`rate_limit` (MODERATE)** policy validated (`crs_blocked` + `robust_stats_anomaly`,
  `state:suspicious`) — expired unapplied (monitor mode).
- **Port scan + SSH guess:** 10.77.10.10 reached **risk 65 (high)**, three independent
  categories (`behavior_stat`, `waf`, `ids`) — a **`source_block`** proposal validated
  (`state:strongly_supported`) — again unapplied (monitor mode). Network-novelty shadow
  detector flagged the source `unfamiliar` on the same window (`/api/network`).
- **Content discovery:** 10.77.10.10 reached **risk 55 (elevated)**, WAF evidence only
  (behaviour discounted as non-independent per ADR-039/SV-1, since the same blocked requests
  drove both) — correctly proposed nothing stronger than watch/rate-limit, never a block,
  matching the single-evidence-category rule (ADR-013/027).
- One benign background source (`10.77.20.213`, then separately `10.77.20.214`) crossed the
  `robust_stats` threshold by a small margin (score 3.5–4.5 vs threshold 3.53) during the SQLi
  and content-discovery runs, producing a harmless `WATCH` only (band stayed below `rate_limit`).
  Consistent with the project's documented false-positive sensitivity.

## Evaluation (known families with ≥3 test runs)

```
afwc experiment evaluate --datasets atk-bruteforce-20261107-{1,2,3},atk-sqli-20261109-1,atk-sqli-20261126-{2,3},atk-sqli-20261206-2,atk-portscan-20261126-1,atk-portscan-20261206-2,atk-sshguess-20261126-1,atk-sshguess-20261206-2 --streaming --warmup p7-sel,p7-sel-shift --out eval-known-families.json
afwc experiment scorecard eval-known-families.json
```

8 of the 11 requested runs produced attack HTTP windows and are scored (`net-ssh-guessing` runs
and the older `net-portscan` run produced no HTTP window — FW01 blocks :22/:80/:3306 before the
app, as the runbook predicts; they are correctly excluded, not silently dropped).

**Scorecard: overall FAIL.**

| Gate | web-bruteforce-login | web-sqli-probe (**new this session**) |
|---|---|---|
| D1 containment | PASS (3/3, 100%) | PASS (4/4, 100%) |
| D2 speed | PASS (median 2.4–5.2 s) | PASS (median 2.0–4.5 s) |
| D3 no collateral harm | **FAIL** (2 legit sources restricted/run; success 0.46) | **FAIL** (2 legit sources restricted/run; success 0.555) |
| D4 value over baselines | **PASS**, pooled: M2 1.00 vs M0 0.00 vs M1 1.00 | |

`net-portscan` and `net-ssh-guessing`: **NOT_RUN** (2 of 3 test runs each now; one more
independent run per family, in a separate session, is still needed).

**Pooled arm comparison (8 runs, bruteforce + sqli):**

| Arm | Recall | FPR | Containment | Latency (median) | Legit request success |
|---|---|---|---|---|---|
| M0 static | 0.0 | 0.0 | 0.0 | — | 1.0 |
| M1 statistical | 0.984 [0.95,1.0] | 0.0 | 1.0 | 3.7 s | **1.0** |
| M2 ML (robust stats + Isolation Forest) | 1.0 | **0.562 [0.41,0.71]** | 1.0 | 3.7 s | **0.566 [0.43,0.71]** |
| S-ML (streaming) | 1.0 | 0.135 [0.04,0.23] | 1.0 | — | — |

**This reconfirms, and extends to SQL injection, the finding behind ADR-045:** the ML arm
catches everything (recall 1.0, containment 1.0) but at the cost of restricting legitimate
background users more than half the time; the statistical arm matches its containment and speed
with zero measured false positives and zero legitimate-user harm, across both measured families.
This is why the lab's default stays `statistical`, not `ml`.

## Still open after this session

1. **`net-portscan`, `net-ssh-guessing`:** 2 of 3 test runs each. One more independent run per
   family, in a separate session (not back-to-back — the project's own methodology requires
   genuinely separate sessions), then the scorecard will give D1–D4 for them too.
2. **`web-content-discovery`:** one variant run added (2 of the ≥3 needed: 1 introduction +
   ≥2 variants). The new-threat learning comparison (`NEW_THREAT_EXPERIMENT.md`) still needs the
   remaining variant run(s) before the frozen-vs-challenger recall comparison can be made.
3. **Holdouts** (`low-and-slow-bruteforce`, `net-slow-scan`): not yet run.
4. **G1/G2** (demo rehearsal, team explanation): unchanged, still open.

Nothing above was tuned, re-run for a better number, or edited after being seen.
