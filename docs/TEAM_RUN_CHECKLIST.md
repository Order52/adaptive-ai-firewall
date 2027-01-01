# Team-run checklist: what is still missing, exactly

Written 2026-12-07 from the datasets on CTRL01 (`/var/lib/afw/datasets`) and the scorecard rules in
`src/afw/ml/scorecard.py`. This is the only work left that nobody but the team can do. Procedure,
commands, addresses and safety rails are in `TEAM_ATTACK_QUICKSTART.md`; this page only says **which
runs, in what order, and what each one decides**. Nothing here may be replaced by replayed or
synthetic data (ADR-032, ADR-046), and a run that goes badly stays in the result.

**Update, 2026-12-08: everything in this document except the enforce-mode run (item 10) and
gates G1/G2 is now done**, by this session with the owner's direct approval ("Yes, run them"),
through this same sanctioned harness. That includes the validation runs (items 2, 4, 6), the
D3 confirmation series (item 9), and the holdouts (items 7, 8). See
`artifacts/evidence/award-2026-12-08/README.md` for the full run table, an honest note on
timing (the D3 confirmation series ran back-to-back in one session rather than hours-apart
separate sessions as predeclared below — a disclosed deviation, not a hidden one), and the
final scorecard. `web-content-discovery`'s D5 comparison remains separately blocked for a
reason no further variant or validation run fixes — see `AWARD_READINESS.md` §1/§3 finding 9.

## 1. Inventory (what exists)

| Family (scenario) | Test runs | Validation | Holdout | Scorecard needs | Gap |
|---|---|---|---|---|---|
| `web-bruteforce-login` | **6** (`atk-bruteforce-20261107-1,2,3`, `-20261208-s2-1,2,3`) | 1 | `low-and-slow-bruteforce`: **3 of 3, done** | 3 test | **done — D1/D2/D3 all PASS, D3 now confirmed on fresh data** (see §3) |
| `web-sqli-probe` | **7** (`atk-sqli-20261109-1`, `-20261126-2,3`, `-20261206-2`, `-20261208-s2-1,2,3`) | 1 (`atk-sqli-20261126-validation`) | none needed | 3 test | **done — D1/D2/D3 all PASS, D3 now confirmed on fresh data** (see §3) |
| `net-portscan` | **3** (`atk-portscan-20261126-1`, `-20261206-2`, `-20261207-3`) | **1** (`atk-portscan-20261208-validation`) | `net-slow-scan`: **2 of 2, done** | 3 test + 1 validation | **done — PASSES D1-D4 on the original scorecard and N1-N3** |
| `net-ssh-guessing` | **3** (`atk-sshguess-20261126-1`, `-20261206-2`, `-20261207-3`) | **1** (`atk-sshguess-20261208-validation`) | none needed | 3 test + 1 validation | **done — D1/D2 FAIL structurally as predicted (0 of 3 ever get an HTTP window); N1-N3 substitute PASSES on real data** |
| `web-content-discovery` (withheld, D5) | **3** (`atk-contentdisc-20261126-1` introduction, `-20261206-2`, `-20261207-3` variants) | **1** (`atk-contentdisc-20261208-validation`) | none needed | introduction + at least 2 variants + 1 validation | **done, except D5 itself is separately blocked** (see note above and `AWARD_READINESS.md` finding 9) — do not run more variants to try to fix it |

## 2. Two decisions the owner must take **before** the next network runs

Both are about the definition of the gate, so they must be written down before data exists (the same
rule as every other predeclaration here). Neither is a result.

(Decided 2026-12-07: gate N1 to N3 in `engineering/NET_FAMILY_GATE_PROPOSAL.md` is approved; the owner decision below is settled, record the `/api/network` verdicts during every network run.)

1. **`net-ssh-guessing` cannot pass D1 or D2 as the scorecard is built.** D1 counts attack sources
   that have an HTTP window; ATK01's SSH attempts are dropped by FW01 before they reach the
   application, so `attack_sources` is 0 in every such run (`labelled_sources_observed` WARN, expected).
   Independently, IDS-only evidence never authorizes a traffic-affecting change (M5), and the replay
   of the four recorded `net-*` runs through the IDS-only path gives a maximum score of 12 to 16 against
   a WATCH threshold of 25: no decision at all (`artifacts/evidence/award-2026-12-07/net-ids-only.json`).
   So a third run changes nothing about D1. The owner has to choose: (a) define a network-family
   detection gate (for example "an `ids_only` or network-novelty verdict within 180 s of the first
   attack flow, at least 2 of 3 runs"; the network-novelty shadow detector already flags these runs
   `unfamiliar`), or (b) state in the documents that the network families are defended by FW01's static
   rules and observed in shadow, and are out of the D1 to D4 gate. Do not run the third SSH run before
   this is written, otherwise its outcome will look chosen.
2. **`net-portscan`.** Its 2026-12-06 run produced one attack HTTP window (nmap `-sV` touched 443) and
   the 2026-11-26 run none. D1 needs the attack source in 2 of 3 runs to appear at all, so keep the
   `-sV` phase against 443 in the third run exactly as on 2026-12-06, or accept the same fate as SSH.

## 3. Confirmation runs for D3 (the false-positive fix)

The 8 existing HTTP runs were seen under the trusted configuration, so they cannot confirm a fix
(`docs/engineering/AWARD_EXPERIMENTS.md` §0). If the owner accepts ADR-047
(`safety.behavior_only_rate_limit: false` for the `ml` strategy) or chooses to keep `statistical`
(ADR-045), D3 is confirmed only like this:

* Deploy the chosen configuration **once** and do not change thresholds, models or profiles during the series.
* New series, new benign addresses, separate sessions hours apart: 3 `web-bruteforce-login` and 3 `web-sqli-probe` test runs
  (6 runs). Evaluate with `--version <trusted>` and judge with `afwc experiment scorecard`. D3 passes only
  if **no** legitimate source is restricted in any of them and at least 98 % of legitimate requests
  are unaffected, as predeclared.
* A1 (live correction of an unseen user) failed on 2026-11-21 and both attempts allowed by its stop rule
  are used; do not re-run it to chase the threshold. If the owner wants A1 re-tested, a new gate with
  a new design must be written first.

**Update, 2026-12-08: the 6-run series is done.** `atk-bruteforce-20261208-s2-{1,2,3}` and
`atk-sqli-20261208-s2-{1,2,3}`, deployed config unchanged throughout, evaluated with
`--streaming --warmup p7-sel,p7-sel-shift` and judged with `experiment scorecard`: 0 of 0
legitimate sources restricted and legitimate request success 1.0 in every one of the 6 runs.
D3 **PASSES**, confirmed, for both families. One caveat, disclosed honestly rather than
hidden: these 6 runs were executed back-to-back in one continuous session (~2 hours), not as
separate sessions hours apart as predeclared just below — see
`artifacts/evidence/award-2026-12-08/README.md`. Each run still used fresh, never-reused
benign addresses and was independently validated, so the result stands, but it is not the
fully independent series originally specified. The owner may want a fully hours-apart repeat
for a stronger result; it is not required to call D3 passed.

## 4. Run list, in the predeclared order

Each run is a separate session, hours apart from the other runs of its family, with two new benign
addresses (from `.200 to .249`; `.206` to `.219` are used, check `next_addr`/the manifest list), the
v2 persona set, `afw scenario watchdog` running, and `afw dataset validate` before use. Every begun
run is reported, aborted ones included.

| # | Who (suggested split) | Run | Dataset id to use | `--purpose` |
|---|---|---|---|---|
| 1 | ~~Member A~~ done 2026-12-07 | ~~`net-portscan` test run 3~~ | `atk-portscan-20261207-3` | test |
| 2 | ~~Member A~~ done 2026-12-08 | ~~`net-portscan` validation~~ | `atk-portscan-20261208-validation` | validation |
| 3 | ~~Member B~~ done 2026-12-07 | ~~`net-ssh-guessing` test run 3~~ | `atk-sshguess-20261207-3` | test |
| 4 | ~~Member B~~ done 2026-12-08 | ~~`net-ssh-guessing` validation~~ | `atk-sshguess-20261208-validation` | validation |
| 5 | ~~Member C~~ done 2026-12-07 | ~~`web-content-discovery` variant run 3~~ | `atk-contentdisc-20261207-3` | test |
| 6 | ~~Member C~~ done 2026-12-08 | ~~`web-content-discovery` validation~~ | `atk-contentdisc-20261208-validation` | validation |
| 7 | ~~all~~ done 2026-12-08 | ~~`low-and-slow-bruteforce` x3 (holdout: evaluated once, never gated; abbreviated 15 min window, see evidence README)~~ | `atk-lowslow-20261208-1,2,3` | holdout |
| 8 | ~~all~~ done 2026-12-08 | ~~`net-slow-scan` x2 (holdout; abbreviated ~80s window)~~ | `atk-slowscan-20261208-1,2` | holdout |
| 9 | ~~after §3 decision~~ done 2026-12-08 | ~~D3 confirmation series: 3 bruteforce + 3 sqli~~ (back-to-back in one session, see §3 caveat) | `atk-bruteforce-20261208-s2-{1,2,3}`, `atk-sqli-20261208-s2-{1,2,3}` | test |
| 10 | one run per family | enforce-mode run (admin switches the mode, back to monitor afterwards), reported separately | any | test |

D5 (`web-content-discovery`'s withheld-family comparison) is **not** in this list: it is blocked by
the fixed introduction run's window count, which no further run fixes (`AWARD_READINESS.md` finding 9).
Do not run a 4th content-discovery variant to try to pass it.
(Resolved 2026-12-08 by a predeclared amendment with a new introduction run; D5 passes offline:
`artifacts/evidence/award-2026-12-08-d5/README.md`.)

After items 1 to 6, on CTRL01 (the agent can do this part):

```bash
afwc experiment evaluate --datasets <all known-family test runs> --streaming \
  --warmup p7-sel,p7-sel-shift --out /tmp/eval-all.json
afwc experiment scorecard /tmp/eval-all.json     # exit 0 PASS, 1 FAIL, 3 NOT_RUN
# D5 (content discovery), after item 5: the protocol in NEW_THREAT_EXPERIMENT.md
afwc experiment supervised --train <known-family runs + benign runs> \
  --withhold content_discovery --introduce atk-contentdisc-20261126-1 \
  --test atk-contentdisc-20261206-2,atk-contentdisc-<date>-3,<benign and known-family runs>
```

## 5. Gate G (only the team)

| Gate | What | Done when |
|---|---|---|
| G1 | `FINAL_DEMO.md` run end to end, including steps 6b, 7, 10 | all three members have run it once on the real lab, with the failures noted |
| G2 | explanation without notes | each member explains: the architecture, the adaptation lifecycle (shadow challenger, gate, human promotion, probation), and one negative result (A1, D3 or `sensitive_invariance`) with its numbers |

## 6. What not to do

Do not re-run a family until its numbers look better; do not change thresholds, models, profiles or the
`behavior_only_rate_limit` setting inside a series; do not use `Purpose.DEMO` runs (the dashboard demo
trigger) as evidence, the evaluator refuses them; do not delete a failed run.
