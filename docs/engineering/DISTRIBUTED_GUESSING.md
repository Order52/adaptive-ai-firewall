# Distributed password guessing (ADR-052): protocol, predeclared

Written 2026-12-31, before the rule was replayed on any dataset or run against the lab.

## The gap

`AuthTracker` (A3, ADR-044) counts failed logins **per source**. An attacker who spreads the guesses for one
account over many addresses, each staying at 4 failures or fewer, never reaches the 5-failure streak, so no
evidence is produced. `SECURITY_AND_LIMITATIONS.md` listed this as an expected miss.

## The rule

Evidence `distributed_guessing` (category AUTH, 20 points + 1 per source above 5, at most 30) for a source when,
inside the existing 900 s lookback, for one account:

* at least **5** distinct sources have failed logins on it that were not followed by a success *from the same
  source*, and those failures total at least **10**; and
* the source being judged has at least **2** of them, one within the last 30 s.

Decisions, in order of importance:

* **Per-source reset.** A success clears only the source it came from. The real user logging in must not hide the
  attack, and the attack must not implicate the real user.
* **No account lockout.** The response is the existing login ladder (throttle the login route for that source).
  Locking the account would hand the attacker a denial of service against its owner.
* **Two failures of its own.** One typo during an attack on your account costs you nothing.
* **Attempts without an account hash are ignored.** Pooling them would merge unrelated users.

The validator, the risk bands and the allowed automatic actions are unchanged.

## Pass criteria (fixed here)

| # | Criterion | Pass when |
|---|---|---|
| DG1 | No benign friction, offline | the rule fires for **0** benign sources over every stored dataset that contains benign logins |
| DG2 | The gap is real | the build *without* the rule places a login control on **0** of the 8 attacking sources in a live run |
| DG3 | Containment, live | the build *with* the rule places a login control on at least **7 of 8** sources, each within 180 s of the first guess |
| DG4 | No collateral harm, live | **0** legitimate sources restricted during DG3, and a USR01 login succeeds while the controls are in force |

A failed criterion stays in this document. The thresholds are not tuned after a result; a change means a new
section and a fresh run.

## Known limits, accepted

* One guess per address is still not contained: with a single failure an attacker is indistinguishable from a user
  who mistyped. It needs a control on the account side (MFA, breached-password checks), not a firewall.
* Spraying many accounts from many addresses, below both the per-source and the per-account limits, stays a miss.
* These are one live run each with `purpose=demo`. They demonstrate the mechanism; they are not scorecard evidence.

## Result, 2026-12-31: all four criteria pass

Evidence: `artifacts/evidence/distributed-guessing-2026-12-31/`.

| # | Measured | Result |
|---|---|---|
| DG1 | 81 datasets, 212,192 logins (73,063 labelled benign): 0 non-attack sources. At most 3 benign sources ever failed on one account; the rule needs 5 | PASS |
| DG2 | Build without the rule: 0 of 8 sources restricted | PASS |
| DG3 | Build with the rule: 8 of 8, 12.0 to 18.2 s after each source's first guess | PASS |
| DG4 | 0 legitimate sources restricted; 9 of 9 USR01 logins succeeded | PASS |
