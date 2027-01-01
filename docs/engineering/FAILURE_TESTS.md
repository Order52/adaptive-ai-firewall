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
| F5 | APP01 forgets its reading position and sends the whole day's log again, while a user makes 60 requests | Evidence is never degraded, nothing is dropped, and every request is recorded with its application record |
| F6 | APP01's power is cut (reset without writing to disk) | Fewer than 2,000 lines arrive, nothing is pushed out of the joining table, and evidence is healthy after 150 s |
| F7 | As F5 | Nothing is dropped and all requests are recorded; the controller says its evidence is incomplete while APP01 is behind, and is healthy again within 120 s |
| F8 | As F6 | At most 200 old application records arrive, nothing is dropped, and evidence is healthy after 150 s |
| F9 | CTRL01 is down during 3,000 ordinary requests, and then WAF01 loses power | At most 700 requests are never recorded (500 lines waiting in memory, two intervals of 100), and evidence is healthy at the end |
| F10 | As F8 | APP01 repeats at most the last 10 MB of its log (60,000 records), every request the user made is recorded once, nothing is dropped, and evidence is healthy again within 30 s |

F9 (`scripts/award/failure_outage.py`) was written after the review below and before its first run.

F5 and F6 (`scripts/award/failure_replay.py`) were added the same day, after the power cut below and before their first run. F7 and F8 replace
them; they were written after run 1 of F5/F6 (below) and before their own first run.

A failed run stays in the evidence folder; a fix gets a new run.

## Runs

**F1 to F3, run 1: F2 failed.** The limit ended after 150.6 s. The WAF let go 121.5 s after the controller's last contact, but
over TLS a connected client kept the stopping controller working for 30 s. It now waits at most 3 s.

**F1 to F3, run 2: all pass.** The block was present in 40 of 40 checks; the limit ended after 133.4 s with the contracts
unchanged; the controller was ready after 6 s and put the limit back.

**F4, run 1: not a test of F4.** The XSS attack earned a 120 s rate limit, never a block, so no longer block could wait for anyone
(the second attack fell inside the first limit, the third was limited again). Of the dashboard's attacks only the port scan earned
an automatic block in earlier runs. Run 2 therefore uses it; the criterion is unchanged (written before run 2).

**F4, run 2: again not a test of F4.** Three port scans earned a 120 s rate limit and then a first 120 s block; the second fell
inside the limit. Only the third block has to wait for approval (120, 240, 480 s), so "three times" in the table was my mistake.
Run 3 repeats the attack until that happens, at most ten times, and waits for each restriction to end first. What has to hold
then is unchanged. (A first start of run 3 with the old script was stopped after seconds and left no result.)

**F4, run 3: cut off by a real failure.** The address had earned a 120 s and a 240 s block when the whole lab lost power (below).
Run 4 repeats it from a new address, otherwise unchanged.

**F4, run 4: not a test of F4.** It started two minutes after the restart below, while evidence was degraded. Every restriction then
waits for a person, and the script took the waiting rate limit for the case it was looking for. It now starts only with healthy
evidence and accepts only a waiting *block*.

**F4, run 5: passes** (`repeat-run5.json`). Three port scans from a new address: blocked 120 s, then 240 s; at the third, the 480 s
block waited for a person and a 300 s block was in force in the same second. No user was restricted.

**F5 and F6, run 1: both failed** (`replay-run1.json`).

- F5: all 60 requests were recorded, 44 with their application record. 1,260 lines from FW01 were dropped while APP01's old log
  filled the queue, and evidence was degraded for over 110 s. Two faults, fixed: FW01's channel did not wait for room in the queue,
  and the queue was emptied only once a second.
- F5's condition was also wrong. While APP01 is behind, its records of current requests are missing, so "never degraded" would be a
  false statement. The first fix had in fact removed that warning. The controller now says so until the sensor has caught up.
- F6: 2,369 lines arrived against a limit of 2,000, but that counted every sensor's normal lines. Nothing was lost and evidence was
  healthy after 4 s. F8 counts old application records only.

**F7 and F8, run 1: both pass** (`replay-run2.json`).

- F7: 201,006 old lines; no request lost (97,238 of the old lines left the joining table without their WAF line); 60 of 60 requests recorded, 43 with their application record (the others' arrived behind
  the old lines). The controller reported incomplete evidence from the first second and was healthy after 114.5 s. That is close to
  the limit of 120 s, and a longer log would take longer. Automatic action waits for a person during that time.
- F8: 59 old lines instead of about 130,000, nothing dropped, healthy after 11 s. Two of ten requests got error 502 while APP01
  restarted.

**F9, run 1: failed** (`outage-run1.json`). All 3,000 requests were lost. WAF01 had moved the waiting lines to files, but after the
power cut all seven files were empty: Linux had not written them yet. The reading position had been saved, so nothing was sent
again. rsyslog then also refused to use the damaged queue, at every later start. The sensors then forced these files to disk
(until run 2 of F7), and a check before rsyslog starts sets a damaged queue aside (`lab/ansible/roles/sensor_tls/files/afw-log-sender-check`).

**F9, run 2: failed** (`outage-run2.json`). 2,988 of 3,000 lost; this time no waiting files were left at all. The web log itself had
every line. Two repeats by hand, which are not runs of F9, lost 16 of 1,000 and 1,008 of 3,000,
each time the first requests of the outage. Why rsyslog had not saved those is not explained. Since its queue cannot be relied on,
the log became the source: after a stop that was not clean, the last 2 MB of each web log
(about 7,000 requests) are sent again, and the controller stores each request id once. The sensors also write changed files to
disk within about 5 s; the system image waited up to a minute.

**F9, run 3: passes, 2 lost** (`outage-run3.json`), before the log was sent again. After runs 1 and 2 this was luck, not proof.

**F9, run 4: passes, 5 lost** (`outage-run4.json`), **but the new part did not work**: the rsyslog service may not change the mode of a
file it has given away. Found in the journal, not by the criterion. It was then tested alone, with the waiting files moved away on
both sensors: 1,000 of 1,000 requests came back, each stored once. From this run on the script waits 20 s instead of 45 s
before the cut, which is the harder case.

**F9, run 5: failed** (`outage-run5.json`). Nothing was lost, but evidence was degraded at the end. Only WAF01 had restarted, so the
repeated lines waited for APP01's half, which never came, and 5,487 were dropped from the full table. An old request is now passed
on without its other half instead of dropped: if it is stored already its id shows that, if not it is stored as unverified, which
the learning never uses. It is over 60 s old, so it is outside every 30 s window that leads to a decision.

**F9, run 6: passes** (`outage-run6.json`). 3,000 of 3,000 requests recorded, evidence healthy. The criterion never changed.

**F9, run 7: passes** (`outage-run7.json`), repeated because F7 (below) changed the log sender again: 3,000 of 3,000 recorded,
evidence healthy.

**F7 and F8, run 2: both failed** (`replay-run3.json`), with the version that passed F9.

- F7: nothing lost, but 135.5 s for 236,012 old lines against a limit of 120 s. That is the speed of run 1 with a longer log, so the
  faster loop from the review had changed nothing on the lab. Two causes, both measured. The real sender pauses 0.1 to 0.2 s after
  it had to wait, and each such gap ended in the processor's pause of one second; its test had used a sender without gaps. And
  forcing the waiting lines to disk (added after run 1 of F9) kept APP01's disk 96 % busy: about 1,000 lines a second, against 9,600
  without it. The next round now starts at once during a backlog, and the forced writes are gone again: the repeated log
  protects the lines now. Because repeating is cheap, it covers 10 MB (about 37,000 requests) instead of 2 MB.
- F8: 9,665 old lines against a limit of 200, healthy after 18 s. F8 assumed that a sensor never repeats its log; since F9 it
  does so on purpose. F8 therefore stays failed, and F10 replaces it. F10 was written after this result and before its own
  first run.

**F7, run 3: passes** (`replay-run4.json`). Healthy again 24.1 s after 239,047 old lines began to arrive (135.5 s before); 60 of 60
requests recorded, 58 with their application record.

**F10, run 1: not a valid test** (`replay-run4.json`). The script reports a pass, but it began to watch only after the connection to the
reset machine had timed out, so it never saw the recovery. It now watches from the moment of the cut. Written before run 2: F10
also needs at least 1,000 repeated lines and a moment at which the controller says its evidence is incomplete, and F9 needs the
journal of WAF01 to show that the log was sent again. Without that, run 4 of F9 had passed with a resend that did not work.

**F9, run 8: passes** (`outage-run8.json`), on the version after the second review below: 3,000 of 3,000 recorded, evidence healthy,
both logs of WAF01 sent again.

**F7, run 4, and F10, run 2: both pass** (`replay-run5.json`), on the same version.

- F7: 242,115 old lines, evidence incomplete from the first second and healthy after 35.1 s; 60 of 60 requests recorded, 57 with
  their application record.
- F10: 48,068 old lines after the power cut, incomplete from 7.0 to 19.1 s, 10 of 10 requests recorded, 8 with their application
  record (the other two got no answer from APP01 while it started).

## A power cut nobody planned (2027-01-01, 06:36 and 06:38)

Ubuntu's automatic update on the lab host replaced libc and other libraries. `needrestart` then restarted every service that used
them, GNS3 included, which cut the power to all VMs, twice within three minutes.

- **Recovery.** The lab started itself, the database and the audit chain were intact, and no block outlived its time.
- **Cause removed in the repository, to be installed on the host:** `lab/host/automation/install.sh` now tells `needrestart` to leave
  GNS3 and the lab services alone; `scripts/preflight.sh` warns while that is missing.
- **Found on the way:** every VM waited two minutes at every boot for a network card that does not exist (netplan writes the card's
  boot-time name `eth0`; it is called `ens3` a moment later). Fixed in the `common` role. All seven VMs rebooted together: booted in
  4 to 6 s each, the controller ready after 12 s, everything reachable after 15 s.
- **Automatic action paused after the restart.** APP01's log sender saved its reading position only on a clean stop. After the cut it
  sent about 130,000 old lines again; 61,891 entries were pushed out of the joining table, the controller correctly called its evidence
  degraded, and automatic action waited for a person. The sender now saves its position every 100 lines, and old records wait in a
  table of their own, where they cannot push out requests happening now.
- **The site's name was lost at every boot** on the client VMs, because cloud-init rewrites `/etc/hosts`. Fixed in the `common` role.

## Independent review of the fixes (2027-01-01)

Eight findings, all reproduced or checked in the code, and fixed with a test (`tests/unit/test_catching_up.py`).

- **Slow clients could suspend automatic action.** The WAF stamps its audit record when a request *begins*. A request sent over more
  than 60 s therefore made WAF01 look behind, and a few at a time would have held back every automatic restriction. Audit records no
  longer count for that.
- **Old requests counted as current.** With the separate table, newer requests could enter the 30 s window before older ones, which
  then stayed in it. The window now checks every entry's time.
- **Emptying the queue was still slow.** The loop still stopped at the first empty moment, so F7 took 114 s. While a backlog comes in,
  a round now waits for the next lines and takes many queues.
- FW01 was never reported as behind; its alerts now count as well.
- A power cut while CTRL01 is down could lose up to 18,000 lines that waited in the sensor's memory. They now go to disk from 500 on.
- Two tests passed without the code they were meant to protect; F8 could have passed without a power cut; F7's report left out the
  97,238 evicted old lines.

## Second independent review: sending the log again (2027-01-01)

Eight findings, two of them serious. All are fixed, each with a test that fails without the fix where code was changed.

- **Failed logins did not count while a sensor was behind.** The two halves of a request waited one second for each other. With one
  sensor 3 s behind, 20 failed logins counted as none. A request is still assessed after a second; if the application's half
  comes later, its login result is added then, once. The stored request itself keeps no login result.
- **If setting a damaged queue aside failed, the log was not sent again.** A full disk was enough. The two steps no longer depend on
  each other, and only the two newest damaged queues are kept.
- F9 and F10 could pass without the log being sent again (tightened above). A gap in the middle of a queue, and files without their
  index, were not recognised as damage. Root gave the new position file to the user `syslog` by path, which that user could have
  redirected. Three safeguards had no test. Two statements in the documents were wrong.
- **Remains:** the 10 MB hold about 37,000 ordinary requests, but far fewer if someone sends very long ones on purpose.
