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
