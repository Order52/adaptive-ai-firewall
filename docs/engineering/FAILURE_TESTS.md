# Failure tests on the live lab (ADR-057)

Written 2027-01-01 before the first run. Question: does a restriction last exactly as long as it should when part of the system
is gone? F1 to F3 use a person's own block and rate limit on an address nobody uses, so no attack is needed
(`scripts/award/failure_live.py`). F4 repeats one dashboard attack from the same address.

| # | What happens | Pass when |
|---|---|---|
| F1 | The WAF helper is stopped for 200 s (longer than FW01's watchdog waits) | FW01's block is present in every check after the first 20 s, and readiness reports the outage |
| F2 | The controller is stopped while a 15-minute WAF rate limit is in force | The limit is gone from the WAF after 90 to 150 s; the request contracts are unchanged |
| F3 | The controller is started again | Ready within 180 s; the limit is put back, and revoking removes it |
| F4 | One address attacks three times in auto mode | The long block waits for approval **and** the address is blocked meanwhile for at most 300 s; no user is restricted |

A failed run stays in the evidence folder; a fix gets a new run.
