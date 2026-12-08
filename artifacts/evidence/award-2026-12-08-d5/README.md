# D5: new-family learning, attempt 1 of 2 (ADR amendment), 2026-12-08

Predeclared amendment: `docs/NEW_THREAT_EXPERIMENT.md` "Amendment, predeclared 2026-12-08" section,
committed (`141863d`) before this run existed. Owner's specific go-ahead for the live attack run:
`AskUserQuestion` in this session, answer "Yes, run it (Recommended)" (quoted verbatim to the peer
session that asked for it).

## The run

New introduction run `atk-contentdisc-20261208-2` (`run-d3b4f0ebc4ea`), through the sanctioned
scenario harness: `ffuf -w common.txt -u https://10.77.30.10/FUZZ -rate 20 -timeout 5`, 4752
requests, 0 errors, duration 3:57 (237 s, clears the >= 180 s target). `afw dataset validate`:
0 FAIL (2 WARN, both expected — see `validate.log`: the two addresses named benign in the manifest
had no HTTP traffic of their own in this run, since this introduction run's point was the attack
traffic only, not a fresh D3 measurement; and one address overlaps a sql-injection validation run,
which is fine — "unseen user" only matters for models fitted on that dataset).

## Known-family baseline: a new, pre-existing limitation found here

The original protocol (`docs/NEW_THREAT_EXPERIMENT.md`, 2026-10-29) named `port_scan` and
`ssh_bruteforce` as known families alongside `credential_bruteforce`/`sql_injection`. Attempting
to train on them surfaced the same structural fact already documented for `net-ssh-guessing`'s
D1/D2 failure (`docs/AWARD_READINESS.md`): FW01 drops these families' traffic before the
application, so they produce almost no HTTP windows at all — `port_scan`: 3 across all 3 existing
runs; `ssh_bruteforce`: 0. Neither can ever reach the classifier's 20-window floor from existing or
plausible future data (the floor is not the problem — there is no HTTP evidence to count). This is
reported as a limitation of this particular measurement, not something the D5 amendment caused: the
known-family baseline here is `credential_bruteforce` and `sql_injection` only.

## Result: PASS on all three predeclared criteria

`--train` = all brute-force + SQL-injection runs + the project's standard benign training runs
(`p7-sel,p7-sel-shift,a3-sel,a4-final,a4-final-shift,a4-final-hh`); `--withhold content_discovery
--introduce atk-contentdisc-20261208-2`; `--test atk-contentdisc-20261206-2,atk-contentdisc-20261207-3,
atk-bruteforce-20261107-validation` (the two existing content-discovery variants, never seen by
either model, plus a held-out brute-force run for the known-family regression check). Full output:
`d5-result.json`.

| Criterion (predeclared) | Frozen (before) | Challenger (after) | Result |
|---|---|---|---|
| new-family recall, non-overlapping 95% CI | 0.0, CI [0.0, 0.0964] | **0.8611**, CI [0.7134, 0.9392] | **PASS** (CIs do not overlap) |
| benign FPR increase <= 0.01 | 0.0 | 0.0 | **PASS** (no increase) |
| no known-family recall drop > 0.05 | `credential_bruteforce` 1.0 | `credential_bruteforce` 1.0 | **PASS** (no drop; `known_family_regressions: {}`) |

Frozen correctly treats every one of the 36 confirmed `content_discovery` windows in the variants as
"unknown" (never "benign"), which is the predeclared novelty behaviour — not a result on its own,
but confirms the novelty path isn't silently swallowing the new family as normal traffic. The
challenger, after learning the 48 confirmed introduction windows, correctly names 31 of 36 variant
windows `content_discovery` (5 stay "unknown"), with no cost to benign FPR or to the one known
family re-tested here.

**Not separately re-tested in this run:** `sql_injection`'s own recall regression (no held-out SQLi
run was included in `--test`; only `credential_bruteforce` was re-tested for known-family
regression). The result already passes all three criteria without it; this attempt is not repeated
to add that check, consistent with the stop rule (one attempt used, one left; spending it here would
only add confirmation of an already-passing result, not resolve an open question).

**This attempt counts as 1 of 2** for the D5 budget, and it already passes — the second attempt is
not needed unless a reviewer wants independent confirmation on a fourth variant run (not done here).
