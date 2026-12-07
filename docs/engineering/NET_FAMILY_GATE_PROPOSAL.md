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
