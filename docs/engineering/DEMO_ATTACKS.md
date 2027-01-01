# The dashboard's attacks, measured (ADR-054)

Eleven attacks can be started from **Launch an attack**. Each runs from ATK01 against WAF01 only, one at a time, with a
kill switch. This page records what the controller really did about the ones added or changed on 2026-12-31.

One live run each, auto mode, `purpose=demo`, by `scripts/measure_demo_attacks.py`. **They show that the mechanism works;
they are not scorecard evidence and give no detection rate.**

| Attack | Evidence | Highest score | Response | Time from first request | Legitimate sources restricted | USR01 logins |
|---|---|---|---|---|---|---|
| Cross-site scripting | WAF + unusual behaviour | 55 | rate limit | 5.7 s | 0 | 10 of 10 |
| Server file theft | WAF + unusual behaviour | 55 | rate limit | 4.7 s | 0 | 10 of 10 |
| Command injection | WAF + unusual behaviour | 55 | rate limit | 3.7 s | 0 | 10 of 10 |
| Content discovery | WAF + unusual behaviour | 55 | rate limit, renewed when it expired | 4.0 s | 0 | 40 of 40 |
| Password spraying | many accounts failing + unusual behaviour | 53 | login control | 12.1 s | 0 | 13 of 13 |
| Distributed guessing | one account failing from many addresses | 48 | login control on 8 of 8 addresses | 12.0-18.2 s | 0 | 9 of 9 |
| Catalogue scraping | unusual behaviour only | 25 | **none: watched** | - | 0 | 22 of 22 |

Evidence: `artifacts/evidence/demo-attacks-2026-12-31/results.json` (first four), `first-attempt-tool-name-visible.json` in
the same directory (spraying), `distributed-guessing-2026-12-31/`, `path-probing-2026-12-31/` (scraping).

## What the first attempt got wrong

`ffuf` puts its own name in every request and the WAF blocks that name (CRS rule 913100). In the first attempt every
request was refused for it, so even catalogue scraping, which breaks no rule, looked "contained". The tools now send a
browser's name, and the affected attacks were run again. The first file is kept because it shows the mistake; its results
for cross-site scripting, file theft, command injection and scraping must not be quoted.

## What this shows, and what it does not

* **The WAF alone is not enough.** With the name hidden, 20 of 80 command-injection probes passed the WAF (paranoia level
  1). The application does not run commands, so they did nothing there. The source was still restricted, because the 60
  that were refused and the unusual behaviour agree.
* **An attack with no signature is noticed, not stopped.** Scraping scored 25 and was watched. Behaviour alone never
  restricts anyone (ADR-047), because it also restricted legitimate users in recorded runs. An operator can act from the
  same page. With the session detector allowed to act (ADR-056, off as deployed) it was slowed down after 11.5 s.
* A rate limit slows an attacker; it does not remove them. The application must still be safe on its own.
* Payloads come from a short fixed list. Someone writing their own could avoid more rules than these did.
