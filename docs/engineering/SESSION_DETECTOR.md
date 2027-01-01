# Session detector (ADR-056): protocol, predeclared

Written 2027-01-01, before any model code existed and before any session feature was computed on any recording.

## Goal

Tell ten ordinary users from attackers, **including attack types the model has never been shown**, without bothering the
ordinary users.

## Why the present detector cannot do it

* It judges 30 s at a time. A user's odd half minute (two typos, a stale link) looks like an attack's ordinary one.
* It describes *how much* a source does, not *in what order*. People follow links: home, list, item, log in, book. Tools do not.
* Behaviour alone is therefore only watched (ADR-047), which leaves an attack with no signature unanswered.

## Design

* **Trained on legitimate users only.** No attack recording is used for fitting or for setting the threshold, so *every*
  attack is unseen by construction. Attacks are used only to score the result.
* **A session, not a window:** the same sliding-window code with a longer window.
* **Order of pages:** a first-order Markov model of benign navigation; a source is surprising when its page-to-page steps are
  improbable for real users. Combined with pace, breadth, errors, failed logins and request size.
* No address, zone, client name, WAF verdict or rule number is an input.
* Reuse (ADR-049): scikit-learn for the one-class part. The Markov step is a smoothed count table.

Candidates: robust one-sided deviations, Isolation Forest, and a covariance (Mahalanobis) model, over the same session
features, with session lengths of 60, 120 and 300 s. **Choice rule:** most development attacks detected, subject to the
validation limit; ties go to the simpler model, then the shorter session.

## Splits (by whole recording)

| Use | Recordings |
|---|---|
| Fit | `p7-train`, `nv1-train`, `nv2-train`, `n2-benign-train` (108 users) |
| Threshold and choice, benign | `p7-val`, `nv1-val`, `nv2-val`, `n2-benign-val` (48 users) |
| Choice, attacks (development) | `atk-bruteforce-*`, `atk-sqli-*` |
| **Held-out benign** | `a3-sel*`, `a4-sel*`, `a4-final*`, `p6-final*`, `p7-sel*`, `nv2-test*`, and the legitimate users in every held-out attack recording |
| **Held-out attack types** | content discovery, slow password guessing, cross-site scripting, file theft, command injection, password spraying, catalogue scraping, distributed guessing |

Left out: every recording with the generator defect that made 22-30 % of legitimate requests fail (`p1-*`, `p6-train`,
`p6-val`, `p6-sel*`, `real-*`). The held-out benign recordings were test data for *earlier* models. They are new to this one,
but not fresh, which is why SD6 exists. Recordings with purpose `demo` show the mechanism and are labelled as such.

The threshold is set on validation users so that **at most 1 of 48** is ever flagged. The held-out sets are scored **once**.

## Pass criteria (fixed here)

| # | Criterion | Pass when |
|---|---|---|
| SD1 | Ordinary users left alone | at most **2 %** of held-out legitimate users are ever flagged |
| SD2 | Unseen attacks recognised | in at least **6 of the 7** held-out attack types other than distributed guessing, every attacking source is flagged |
| SD3 | Not borrowed from the WAF | SD2's result is also reported with every WAF-refused request removed; no pass mark, but it must be published |
| SD4 | Fast enough | median time from first request to flag at most **30 s** |
| SD5 | Worth having | on the same recordings, strictly better than the present statistical detector on SD1 or SD2, and no worse on the other |
| SD6 | Live, fresh | ten new users (new seeds) at the same time as attacks from the dashboard's existing set: **0** of 10 users flagged, and every attack that SD2 covers flagged |

**Distributed guessing is expected to be missed**: four requests per address is not a session. ADR-052 covers it.

**What a pass allows.** Only if SD1 to SD6 all pass may session evidence, by itself, lead to a *rate limit* in auto mode:
short, self-expiring and through the unchanged validator. It never leads to a block by itself. If any criterion fails, the
detector stays watch-only and the failure stays in this document. Nothing is re-tuned on held-out data; a change means a new
section and fresh recordings.

## Result of version 1, 2027-01-01: SD1 failed

Evidence: `artifacts/evidence/session-detector-2027-01-01/`. All nine candidates flagged 15 of 15 development attacks, so the
choice rule took the simplest: one-sided deviations over 60 s.

| # | Measured on the held-out recordings (scored once) | Result |
|---|---|---|
| SD1 | **44 of 182** legitimate users flagged (24 %, CI 19-31 %); the limit was 2 % | **FAIL** |
| SD2 | 7 of 7 attack types, every source flagged (19 of 19); distributed guessing 0 of 16, as expected | PASS |
| SD3 | With WAF-refused requests removed, every source that still had a session was flagged (8 of 8); cross-site scripting and file theft had none left | reported |
| SD4 | Median 10 s | PASS |

So version 1 is not used. The cause is specific: 34 of the 44 are all the users of one traffic style, and their surprise
comes from one step, *bookings -> booking refused* (an invalid date, answered 422). Training users never made that mistake, and
the model had no way to say "a known step with an unusual outcome": it treated it as a step never seen at all. Attack sources
scored at least 2.9 times the threshold and legitimate users at most 1.9 times, so the two groups do separate; the line was in
the wrong place.

## Version 2, predeclared 2027-01-01 before any fresh recording was made

Every recording used above is now **development data**. What changed, and why:

1. **A step is "where it goes" times "how it turned out"**, each falling back to overall habits when a page is rarely seen.
   Still fitted on the original 108 users only, the traffic style that broke version 1 drops from 34 of 34 flagged to 0.
2. **Request size is removed.** It raised the weakest attack's score, but it mostly measures the client's headers: it would
   have told browsers from scripts, and flagged every real browser.
3. **One model kind.** Isolation Forest and covariance were no better on the development attacks, so they are not kept.
4. **The line** is 25 % above the highest-scoring legitimate user of the development recordings. No attack is used to place it.

Frozen in `artifacts/evidence/session-detector-2027-01-01/v2/model.json`: 247 users below it (highest 2.75), line at 3.44,
weakest attack at 5.39. That gap was seen while developing, so it proves nothing yet.

**Fresh recording** (`scripts/award/session_record.py`): 48 new users with new seeds (24 mixed, 8 households, 8 of the first
generation, 8 in the style version 1 had never met) at the same time as the dashboard's existing web attacks, one after the
other, in monitor mode. Scored once.

| # | Criterion | Pass when |
|---|---|---|
| V1 | Ordinary users | **0 of 48** flagged |
| V2 | Attacks | every attacking source of all 8 types that form a session is flagged; distributed guessing is reported, expected missed |
| V3 | Speed | median at most 30 s |
| V4 | Worth having | the statistical detector, live on the same traffic, flags more users or misses more attacks |
| V5 | Live, in auto mode, after wiring it in | ten further new users: **0** restricted; catalogue scraping, which only behaviour reveals, restricted within 60 s |

V1 to V4 must pass before it is wired in, V5 before it may act by itself. The limits under "What a pass allows" are unchanged.
**What this cannot show:** the users are simulated, and 0 of 48 still allows a true rate of up to 7 % (95 %). It is a lab result.

## Result of version 2, 2027-01-01: passed V1 to V4, and is still not used

Recording `fresh-session-20270101`, scored once (`v2/fresh-predeclared-rule.json`). After the freeze a code review added that two
judgements more than 60 s apart no longer confirm each other; scored again with that rule, every verdict is the same.

| # | Measured | Result |
|---|---|---|
| V1 | 0 of 48 users flagged; the highest reached 75 % of the line | PASS |
| V2 | all 8 attack types flagged, 1 source each; the weakest, scraping, was 1.6 times the line. Distributed guessing 0 of 8, as expected | PASS |
| V3 | median 10 s, the shortest time two judgements allow | PASS |
| V4 | the statistical detector called 47 of the 48 users anomalous at least once (`v2/statistical-detector-same-traffic.txt`); it missed no attack | PASS |
| V5 | not run | - |

Without the WAF-refused requests, the 6 types that still form a session are all flagged; cross-site scripting and file theft do
not form one.

**Why it is not used.** An independent review asked what happens to people who do not follow the generator's script, and the
criteria had not. The simulated users never go *back to the list* or filter it twice. Of 40 computed visitors who did so at human
speed, **40 were flagged**, and 40 of 40 who opened only car pages (`v2/out_of_order_check.py`). Version 2 had learned the script,
not people. V1 could not have shown this, because its fresh users follow the same script.

The review also found that: these attack types were never used to fit the model or place the line, but were known while it was
developed, so V2 shows repeatability more than novelty; the 8 users of the `shared` style are one process; and "34 of 34 to 0" for
version 1's problem is true by construction, since those users are among the ones the line is placed above.

## Version 3, predeclared 2027-01-01 before any of its recordings was made

Same features, same model, same rule for the line. Only the people change.

* **People without a script** (`AFW_PERSONA_SET=v3`): every user draws random habits for what to do next: back to the list,
  filter, reload, reviews, several cars at once, log in, book. They read for 1.5 to 8 s per page (median).
* **Fit:** the original 108 users and 48 of these. **Line:** 25 % above the highest of the 247 earlier users, the 48 of
  version 2's recording and 24 further free browsers. No attack is used for either.
* **Held back:** a browsing style that is in neither: people who go back and forth between 2 to 4 favourite cars (`compare`).

After the freeze, one fresh recording with new seeds: 48 users (16 free, 16 comparing, 16 of the earlier kinds) during the
dashboard's web attacks, with scraping three times. Scored once.

| # | Criterion | Pass when |
|---|---|---|
| W1 | Ordinary users | **0 of 48** flagged, the 16 of the held-back style included |
| W2 | Attacks | every source of the 8 types that form a session is flagged, scraping 3 of 3; distributed guessing reported |
| W3 | Speed | median at most 30 s |
| W4 | Not borrowed from the WAF | result without WAF-refused requests published; scraping still 3 of 3 |
| W5 | Live, in auto mode, ten new users against ten attacks | **0** users restricted; scraping restricted within 60 s |

If the free browsers push the line above an attack, that is the result: it will be reported and the line will not be lowered.
It may act by itself only if W1 to W5 all pass, within the limits under "What a pass allows". **Known limit:** whoever copies an
ordinary visit, in order and at human speed, looks like a visitor. The users are still simulated, and real people have not been
measured.

**Frozen** in `v3/model.json` (copied to `config/session_model.json`) before the fresh recording: 156 users fitted, 319 below the
line (highest 2.64), line at 3.30, weakest attack of the development recordings 4.34 (scraping). The out-of-order visitors that
version 2 flagged 120 times out of 120 are flagged 0 times (`v3/out-of-order-check.txt`). The price is that the order of pages
now says less: most of the separation comes from pace, repetition and failures.

**A second code review, before the fresh recording was scored,** reproduced further faults in the wiring, all fixed with tests.
Switched off, it still raised scores and created watch entries; now it only writes a log line, and a test replays a scraper with
and without the model and requires identical scores, policies and records. The shared-address guard counted accounts in the
newest 5,000 requests only, so one busy client could hide the other people behind an address (this also affected the older block
guard); the database now counts over the whole hour. Requests refused by our own rate limit no longer count as independent
evidence, so a limit cannot renew itself. The model, its features, its line and the judging rule did not change.

## Result of version 3, 2027-01-01: W1 to W5 passed

Recording `fresh-session-20270101b`, scored once; live run `v3/live-ten-against-ten.json`.

| # | Measured | Result |
|---|---|---|
| W1 | 0 of 48 users flagged, the 16 of the held-back style included; the highest reached 75 % of the line. One slow reader never made enough requests to be judged | PASS |
| W2 | all 8 types, 10 of 10 sources; scraping 3 of 3 at 1.3 times the line. Distributed guessing 0 of 8, as expected | PASS |
| W3 | median 10 s | PASS |
| W4 | without the WAF-refused requests: scraping 3 of 3, both kinds of password guessing, content discovery, and SQL injection (85 s) still flagged. **Command injection is not**, and cross-site scripting and file theft form no session | published |
| W5 | ten new users against ten attacks in auto mode: **0 of 10 users restricted**, 10 of 10 attacks contained (17 of 17 addresses). Scraping was limited after **11.5 s**, by behaviour alone | PASS |

In W5 only scraping depended on this detector; the other nine were contained by the existing rules. On the recording, the
statistical detector called 47 of the 48 users anomalous.

**A legitimate script was limited, six times.** The measurement logs in every 3.3 s from `10.77.20.10` to check that users still
get in. It is not one of the ten users, but it is harmless, and the detector took it for a machine, correctly. All its logins
succeeded, because the limit is moderate. An uptime monitor or a partner's script would meet the same: it belongs on the protected
list before the switch is used.

**State.** Deployed and observing. The dashboard's *AI learning* tab lists every source that crossed the line (`GET /api/sessions`). `safety.session_rate_limit` is **false**: it was on only during W5. Turning it on lets behaviour
alone slow a source down, which ADR-047 (owner-approved) rules out, so that is the owner's decision. Before going back to a build
older than this one after it has been on, restore a backup: older code cannot read assessments that contain session evidence.

**Limits.** Users are simulated and real people have not been measured; 0 of 48 still allows up to 7 %, somewhat more because
the 4 `shared` users are one process. The attack types were known during development, though never used for fitting or for the
line. Copying an ordinary visit at human speed evades it.

## One hundred users, predeclared 2027-01-01 before the recording

Version 3 as frozen, nothing changed. 100 new independent users (40 free, 30 comparing, 20 mixed, 10 households; new seeds) browse
during the dashboard's web attacks, which run one after another, in monitor mode. Scored once.

| # | Criterion | Pass when |
|---|---|---|
| H1 | Ordinary users | **0 of 100** flagged; any other number is reported as it is |
| H2 | Attacks | every source that forms a session is flagged; distributed guessing reported |

Whatever the result, the model, its line and the switch (`session_rate_limit: false`) stay as they are.

**Result: H1 and H2 pass** (`hundred-users-20270101`, scored once).

- **H1: 0 of 100 users flagged** in 38,216 requests (95 % interval 0 to 3.7 %). The closest user reached 78 % of the line; the
  weakest attack that was flagged reached 131 %.
- **H2: all 10 sources that form a session flagged**, median 10 s (password spraying 20 s), three scraping runs included. The 8
  addresses of distributed guessing send too few requests to be judged.
- Without the requests the WAF refuses, command injection is again not recognised, XSS and file theft form no session, and SQL
  injection takes 85 s.

What the whole controller decided meanwhile (monitor mode, so recorded and not applied; not a predeclared criterion): a restriction
for **0 of the 100 users** and for **15 of the 18 attack addresses**, the distributed ones included (ADR-052). The other three are
the scraping runs: this detector noticed them, and with the switch off they are only watched. The statistical detector put 80 of
the 100 users on the watch list at some point, which changes nothing for them but is noise for the operator.
