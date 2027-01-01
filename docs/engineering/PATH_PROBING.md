# Path probing (ADR-055): protocol, predeclared

Written 2026-12-31, before the rule was replayed on any dataset and before the disguised baseline run had finished.

## Why

Reviewing the new demo attacks showed that `ffuf` names itself in every request and OWASP CRS blocks that name (rule
913100). **All five recorded content-discovery runs, and most SQL-injection runs, were blocked that way**, so they do not
show that the system recognises the behaviour. A real attacker sends a browser's name. Without the WAF's help the only
evidence left is "unlike normal users", which is watched but never restricted (ADR-047).

## The rule

Evidence `path_probing` (new category PROBING) for a source with **more than 10 different paths answered 404** inside one
30 s window. 20 points + 1 per path above 10, at most 30.

* **Reused, not invented** (ADR-049): the threshold is CrowdSec's `crowdsecurity/http-probing` scenario (capacity 10,
  distinct paths, per source). CrowdSec itself stays out: it would be a second control plane.
* **Different paths, not requests**: a page with one broken image reloaded fifty times is one path.
* **Never double-counted** (ADR-027): the behaviour detectors see the same 404s, so their verdict corroborates this
  evidence only if the source is still unusual without those requests. Probing alone therefore leads to a rate limit,
  never to a block.

The validator, the risk bands and the allowed automatic actions are unchanged.

## Pass criteria (fixed here)

| # | Criterion | Pass when |
|---|---|---|
| PP1 | No benign friction, offline | the rule fires in **0** benign windows over every stored dataset |
| PP2 | The gap is real | disguised content discovery is **not** restricted by the build without the rule |
| PP3 | Containment, live | the same attack is restricted within 60 s of its first request by the build with the rule |
| PP4 | No collateral harm, live | 0 legitimate sources restricted; USR01 logins succeed throughout |
| PP5 | It stays narrow | catalogue scraping, whose pages all exist, produces no `path_probing` evidence |

If PP2 fails, the rule is not needed and is not added. A failed criterion stays in this document.

## Result, 2026-12-31: PP2 failed, so the rule was not added

`artifacts/evidence/path-probing-2026-12-31/before.json`, live, build without the rule, tools sending a browser's name:

| Attack | Requests refused by the WAF | Highest score | Restricted | Legitimate sources restricted |
|---|---|---|---|---|
| Content discovery (`ffuf`, common word list) | 3 of the newest 1000 | 55 | yes, twice (the first limit expired and was renewed) | 0 |
| Catalogue scraping | 0 of 480 | 25 | no, watched | 0 |

* **PP2 failed.** Disguised content discovery was restricted anyway. Word lists ask for sensitive files, the WAF refuses
  those, and that corroborates the unusual behaviour. By the rule fixed above, path probing is not added.
* PP1, PP3, PP4 and PP5 were not run: there is no rule to test.
* **What this leaves open.** Containment rested on 3 refused requests. A hand-made word list without sensitive names would
  probably be watched and not restricted. That was not measured; testing it needs a new protocol, not a reading of this one.
* `seconds_to_first_restriction` is wrong (negative) for content discovery in that file: the script read the first request
  from the newest 1000 only. Fixed afterwards; `engineering/DEMO_ATTACKS.md` has the re-measured time.
