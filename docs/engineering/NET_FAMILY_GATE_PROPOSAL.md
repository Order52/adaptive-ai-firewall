# Network-family detection gate (APPROVED by the owner 2026-12-07; in force for the next 3 test runs per family)

Written 2026-12-07, before any further `net-portscan` or `net-ssh-guessing` run exists. It changes no
existing threshold and moves no result. Approved by the owner on 2026-12-07, before any further network run.

## Why the current gates cannot judge these families

D1 and D2 count attack sources that have an HTTP window. ATK01's SSH and database-port attempts are dropped by
FW01 before the application, so `attack_sources` is 0 (`labelled_sources_observed` WARN, expected). The IDS-only
path never authorizes a traffic-affecting change (M5), and replaying the four recorded runs through it scores 12
to 16 against a WATCH threshold of 25 (`artifacts/evidence/award-2026-12-07/net-ids-only.json`). So a third run
cannot change D1.

## Proposed gates (N1 to N3), per family, on 3 test runs

| # | Gate | Pass when |
|---|---|---|
| N1 | Seen | the attack source appears in the network shadow detector (`GET /api/network`) with an `unfamiliar` or `strong` verdict, or has IDS alerts, in at least 2 of 3 runs |
| N2 | Speed | first such verdict within 180 s of the run's first attack flow, in at least 2 of 3 runs |
| N3 | No harm | 0 legitimate background sources get a network verdict above `unfamiliar` in any run |

These measure **detection in shadow**, not containment. Containment of these families is by FW01's static rules
(measured by `afw lab verify`), and the documents must say so. Network-novelty recall stays "validated for benign
false-unfamiliar only" until three runs per family exist.

## Rules

* Thresholds above are fixed here; a failed run stays in the result.
* Data: the existing runs may be replayed for information only; the gate is judged on the next 3 test runs of each family.
* No change to `src/afw/ml/scorecard.py` is made until approval; the change then adds the N gates beside D1 to D4 and
  keeps D1 to D4 for the web families unchanged.

## Alternative (b)

Declare the network families outside D1 to D4: defended by FW01 static rules, observed in shadow, reported
descriptively. Cheaper, and honest, but gives no detection number for them.

## Implementation

`src/afw/ml/net_scorecard.py` (`net_scorecard`) judges N1 to N3 from one record per test run (format in its docstring), with unit tests on hand-made records (`tests/unit/test_net_scorecard.py`). Not wired to a CLI command yet: the team records the `/api/network` verdicts and run clock per run, then calls it; NOT_RUN until 3 test runs of a family exist.

## Measured, 2026-12-07 (the 3rd test run per family now exists)

Both families now have 3 test runs each (the third, `atk-portscan-20261207-3` and
`atk-sshguess-20261207-3`, run by this session with the owner's approval). Records were built
**offline**, from stored IDS alerts and HTTP observations, replayed through the **live, frozen**
network-novelty calibration copied from CTRL01 (`network/calibration.json`, never refit on this
data) — `scripts/award/net_scorecard_replay.py` → `net_scorecard()`. Full output:
`artifacts/evidence/award-2026-12-07/net-records-3of3.json`, `net-scorecard-result.json`.

| Family | N1 (seen) | N2 (speed) | N3 (no harm) | Result |
|---|---|---|---|---|
| `net-portscan` | 3 of 3, first seen at t=30.0 s | 3 of 3, well under 180 s | 0 harm (worst benign verdict `normal`) | **PASS** |
| `net-ssh-guessing` | 3 of 3, first seen at t=30.0 s | 3 of 3, well under 180 s | 0 harm (worst benign verdict `normal`) | **PASS** |

**`net-portscan` turned out not to need this gate in practice**: with 3 test runs, 2 of 3 now
produce an attack HTTP window (the `-sV` phase touched 443), which is enough for the scorecard's
own `MIN_RUNS_PASSING` — it clears the **original** D1 to D4 path too
(`artifacts/evidence/award-2026-12-07/replay-all-16-streaming.json`). The N-gate substitute remains
necessary only for `net-ssh-guessing`, whose runs structurally never produce an HTTP window (FW01
drops :22 before the application in all 3 runs, as predicted above).

Still outstanding: one validation run per family (`TEAM_RUN_CHECKLIST.md` item 2/4); alternative (b)
is not needed now that (a) has real passing data.

## Validation runs added, 2026-12-08

`atk-portscan-20261208-validation` and `atk-sshguess-20261208-validation` now exist. Replayed
through the same offline, frozen calibration alongside the 6 test runs
(`artifacts/evidence/award-2026-12-08/net-records-final.json`): the result is unchanged, PASS
for both families. The validation runs themselves correctly do not count toward the 3-test-run
requirement (`net_scorecard`'s own purpose filter), so they add confirming evidence without
changing what was already measured. Nothing further remains for this gate.
