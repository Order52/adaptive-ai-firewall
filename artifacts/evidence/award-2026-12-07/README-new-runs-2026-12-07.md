# New team-harness attack runs, 2026-12-07 (this session)

Run through the existing harness (`afw scenario begin/mark/end`, registry targets only, kill
switch and watchdog running), after the user's explicit approval for this session to run them.
Monitor mode throughout; nothing applied automatically. Not synthetic, not a dashboard demo run.

| Run ID | Scenario | Dataset | Tool | Benign bg | Duration | `dataset validate` |
|---|---|---|---|---|---|---|
| run-817491bf0393 | net-portscan | atk-portscan-20261207-3 | nmap 7.x `-sS`/`-sV`, ports 443/22/80/3306 | 10.77.20.228/.229 | 19:19:55-19:20:45 | 0 FAIL; WARN provenance 8/37 (WAF-blocked, never reached app) |
| run-158c12b912a7 | net-ssh-guessing | atk-sshguess-20261207-3 | hydra 9.5 (timed out, FW01 drops :22, expected) + 40 raw TCP connects | 10.77.20.228/.229 | 19:26:35-19:28:37 | 0 FAIL; WARN labelled_sources_observed (ATK01 no HTTP obs, expected) |
| run-3a7e6e811419 | web-content-discovery (variant 2) | atk-contentdisc-20261207-3 | ffuf 2.x, `common.txt` (4751 words), `-mc all` | 10.77.20.232/.233 | 19:34:11-19:34:33 | 0 FAIL; WARN provenance 4752/4781 (every fuzzed path WAF-blocked 403); WARN labelled_sources_observed on one benign address (a background user had no HTTP window in this 22 s run, harmless) |

## What the replay and scorecard show (full 16-run set: the above 3 plus the 13 already recorded)

Evaluated with `afw experiment evaluate --streaming --warmup p7-sel,p7-sel-shift` (trusted profile
v2, **config now carrying ADR-047**, `behavior_only_rate_limit: false`), then `afw experiment
scorecard`. See `replay-all-16-streaming.json` / `.scorecard.json`.

* **D3 (no collateral harm) now PASSES everywhere it can be judged**: 0 of 0 legitimate sources
  restricted across all 12 attack-bearing runs, legitimate request success 1.0 in every one.
  Of these, 3 (today's portscan/sshguess/content-discovery runs) are genuinely new data never
  evaluated under any configuration before; the other 9 were seen before, now re-evaluated under
  the new config — re-evaluation of old runs is not independent proof, but these 3 new runs are a
  first independent confirmation point. The predeclared 6-run bruteforce+sqli series
  (`TEAM_RUN_CHECKLIST.md` §3) is still the formal confirmation step for those two families.
* **`net-portscan` now has 3 test runs (2 with an HTTP window) and PASSES D1, D2, D3** on the
  existing scorecard, with no new gate needed: containment 1.0 in both scored runs, latency 4.8-5.0 s,
  0 harm. The 2026-11-26 run produced no HTTP window (nmap stopped at SYN-only); 2 of 3 is enough
  for `MIN_RUNS_PASSING`.
* **`net-ssh-guessing` still FAILS D1/D2** on the existing scorecard (0 of 3 runs produce an HTTP
  window; FW01 drops :22 before the application in every run, exactly as the runbook predicts).
  This is the structural gap `NET_FAMILY_GATE_PROPOSAL.md` was written for.
* **The approved N1-N3 network gate (`ml/net_scorecard.py`) now has real data for both families,
  replayed offline through the live, frozen network-novelty calibration** (never refit on this
  data): **PASS** on every sub-gate for both `net-portscan` and `net-ssh-guessing` (seen in 3 of 3
  runs, within 30 s of the first attack flow in every case, 0 harm to the benign background).
* **D5 (withheld-family learning comparison) is still blocked**, for a newly found, different
  reason than before: `afw experiment supervised --withhold content_discovery --introduce
  atk-contentdisc-20261126-1` needs at least 20 confirmed windows of the family from the
  introduction run to retrain the classifier; that run (fixed by the predeclared protocol order,
  cannot be redone) produced only 4. Two variant runs now exist (2026-12-06, 2026-12-07) and are
  not the blocker. The classifier's 20-window training floor was not lowered (that would be
  moving a threshold after seeing this failure); this is reported as a limitation, not a result.
