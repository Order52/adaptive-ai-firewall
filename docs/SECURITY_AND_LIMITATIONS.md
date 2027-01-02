# Security and limitations

Threats, adversaries and mitigations: `THREAT_MODEL.md`. Trust boundaries and
communication flows: `ARCHITECTURE.md` §3. This page lists the safety invariants and
the known gaps — stated plainly, including the ones that don't flatter the project,
because an honest limitations section is part of the engineering, not a weakness to
hide. Supply-chain and build-pipeline checks (CodeQL, image scanning, dependency
updates) are covered in `CI_CD.md`.

## Safety invariants (enforced in code, tested)

- An anomaly **alone** never authorises a traffic-affecting change — a block needs ≥2
  independent evidence categories (ADR-013). Risk is a capped additive **evidence
  score**, never presented as a probability.
- Protected/management addresses are always refused (probe source, CTRL01, WAF01, FW
  gateway). Verified: such a block ends `rejected`.
- Enforcement is **level-triggered and ownership-aware** (idempotent duplicates,
  overlaps, restarts, reboots). Policies are bounded-duration and expire.
- Learning is anti-poisoning. The trusted profile and champion are frozen. Batch
  candidates and the online challenger learn only from authenticated, untainted,
  population-level benign traffic, under the following controls:
  * source-share and rate caps;
  * sensitive-feature limits;
  * similarity-based corroboration for anomalous windows.

  Promotion needs a passing gate (incl. real-attack recall) and a human admin; probation
  rolls back automatically (ADR-012, ADR-028, ADR-030).
- Evidence from a stale sensor (no heartbeat for 150 s) is marked degraded and
  automatic enforcement pauses (ADR-031). IDS-only evidence never exceeds WATCH.
- Dead-controller fail-safe: FW01 flushes dynamic blocks within ~120 s without
  heartbeats (ADR-009), and the WAF helper drops its source restrictions after 120 s without the
  controller (ADR-057). Only restrictions on sources end; the request contracts stay.

## API and host protection (Phase 3 review, `SECURITY_CHECKLIST.md`)

- Token expiry, revocation and listing; constant-time hashed lookup; 0600 token file.
- Per-route role matrix enforced and tested; no route returns 500 on hostile input.
- Rate limits, authentication-failure lockout, 64 KiB body cap, CSP and other security headers.
- Controller sandboxed by systemd (exposure 8.3 to 2.9); SSH hardened on all Linux VMs.
- **Accepted risks:** the five existing lab API tokens do not expire (issued before expiry
  existed); SSH password login stays on at the owner's request (lab only; undo with
  `scripts/set_vm_passwords.sh --lock`); automatic security updates are off by default so
  evidence runs use a frozen system.

## Limitations (honest)

- **The chat misunderstands about one request in twenty.** On 42 unseen questions it prepared a wrong card twice, so it
  missed its own pass mark (`RESULTS.md` §11). Nothing happens without a person confirming the card.
- **While a sensor catches up, automatic action waits for a person.** A web log of 242,000 old lines took 35 s, a power cut 19 s (F7 and F10 in
  `engineering/FAILURE_TESTS.md`). Blocks already in force are not affected.
- **Attack-side results cover scripted lab scenarios only**
  (`artifacts/evidence/award-2026-12-08/README.md`, `AWARD_READINESS.md` §1). Brute force and
  SQL injection pass D1-D3 under the deployed ADR-047 configuration (D3 series run back-to-back
  in one session); the earlier ML configuration failed no-collateral-harm, and the default
  strategy stays `statistical` (ADR-045). D4 passes only over static rules: M2 equals M1.
  Port scan passes D1-D4; `net-ssh-guessing` fails D1/D2 (its N1-N3 substitute gate passes).
  Content discovery is contained and its D5 new-family comparison passes offline
  (`artifacts/evidence/award-2026-12-08-d5/README.md`). Holdouts were abbreviated. No
  challenger has been promoted. **This project generates no attack traffic of its own** —
  these runs used the team's standard tools, through the M6 harness, from the lab's own
  isolated attacker host. The one narrow, disclosed exception is the dashboard's
  admin-only, disabled-by-default demo trigger (ADR-046), which re-runs these same
  fixed, team-reviewed scenarios on demand for live presentation; its traffic is tagged
  dataset purpose `demo` and is refused everywhere a result above is computed, so it can
  never substitute for, or be mistaken as, one of these evaluation runs.
- **High false-positive rate under a workload shift.** The v2 detectors, trained on one
  5.4-minute run of six addresses at one request cadence, flagged 13 % (robust stats) to
  72 % (Isolation Forest) of windows when the same personas ran at a slower cadence ten
  days later (`RESULTS.md` §3; P1 measures unseen users). Do not run enforce mode on
  this profile.
- **Online learning runs live but has not improved the deployed model.** The shadow challenger
  learned 607 to 1182 windows in the 2026-11-21 test
  (`artifacts/evidence/final-year-2026-11-21/README.md`); the promotion gate still refuses it on
  `sensitive_invariance` (`artifacts/evidence/award-2026-12-08/challenger-evaluate-20261208.log`),
  so nothing was promoted.
- **Residual poisoning risk.** Two or more colluding, tenured, behaviourally similar
  sources can corroborate each other (corrected 2026-12-08: the A2 sweep shows one source cannot poison the learner, two or more can; see `engineering/HARD_TESTS_2026-12-08.md`). It affects the shadow challenger only: a poisoned challenger still has to pass the promotion gate and a human approval. SV-1 (fixed, ADR-039): independence is now
  tested by re-scoring the window without the evidence-generating requests; occlusion
  had called up to 76 % of auth-caused anomalies independent. A source that only
  fails logins is therefore rate limited, not blocked, unless something else about it
  is anomalous. Verified offline on synthetic feature-level cases; real attack runs
  are still needed.
- **Telemetry loss window.** Closed for WAF01/APP01 by RELP over mutual TLS (ADR-038):
  in a dead-session test 150 of 150 lines arrived (plain TCP lost 105 of 150). An
  acknowledgement means "queued in memory", so a controller crash can still lose lines
  acknowledged but not yet processed (normally under a second). If a sensor loses power while CTRL01 is
  down, its waiting lines can be lost; it therefore sends the last 10 MB of each web log (about 37,000 ordinary requests; far fewer with very long addresses or browser names) again, and
  3,000 of 3,000 requests arrived (F9, run 6). In a longer outage that ends in a power cut, older ones can still be missing. FW01's IDS feed stays
  on syslog-ng TLS (no RELP in OPNsense) and keeps the loss window of about 100 s. FW01's IDS feed is authenticated (mTLS since 2026-10-28, ADR-035) and,
  since ADR-037, heartbeats every 30 s while Suricata runs; a stopped Suricata or feed
  makes the `ids` sensor stale. The heartbeat cannot show that Suricata still inspects
  traffic correctly, only that it runs and its log path reaches CTRL01.
- **IDS visibility.** Client→WAF traffic is HTTPS, so Suricata mainly catches scans and
  non-HTTPS signatures; IDS is supporting evidence only and never blocks alone.
- **Low-and-slow / distributed.** One account guessed from many addresses is now caught
  (ADR-052: live, 0 of 8 addresses restricted before, 8 of 8 after). Still missed by design: one
  guess per address, spraying many accounts from many addresses below both limits, and slow
  misuse outside the login route.
- **An attack that only looks unusual is watched, not blocked** (ADR-047). Blocking on behaviour
  alone restricted legitimate users in every recorded run, so a human decides. The catalogue
  scraping demo shows exactly this. The session detector (ADR-056) can slow such a source down, if the owner turns on
  `safety.session_rate_limit`. Its known limits: harmless scripts and monitors look like machines and must be put on the
  protected list first; an attacker who copies a normal visit at human speed is not seen; it has only met simulated users.
- **Most recorded web attacks announced their tool.** In all 5 content-discovery datasets and 7 of 8
  SQL-injection datasets the WAF recognised the scanner's *name* (CRS rule 913100). One SQL-injection
  run without it still had 20,649 of 34,368 requests blocked. Since 2026-12-31 the demo attacks send a
  browser's name (`engineering/DEMO_ATTACKS.md`); the older scorecard runs were not repeated.
- **Model training read uncapped data (fixed 2026-12-31).** `build_candidate` limited one source
  to 35 % of the behaviour profile but trained the models on every window, so a busy source could
  dominate them while the gate reported a healthy share. No deployed model came from this path.
- **Self-signed lab PKI.** Fine inside the lab only. The controller API is HTTPS with a
  lab-CA certificate (since 2026-10-28); clients must be given the lab CA. The CTRL01
  certificate also names `localhost`/`127.0.0.1` for the SSH tunnel, so any client
  that trusts the lab CA accepts it on a local port.
- **Direct access over Tailscale (ADR-058).** The dashboard, GNS3, the two desktops and the rental site answer
  computers named by address on the host. Whoever controls a named computer reaches USR01's desktop without a
  password. Requests through it reach the controller from the host's address, so they share one rate limit.
- **Single-host scale.** ~7 GB of a 16 GB host; the modular-monolith design scales to
  more apps/sensors/backends by configuration, but large-scale throughput is untested.
- **ML caveats.** Isolation-Forest/robust-stats scores are anomaly scores, not
  calibrated probabilities. Single-row IF scoring is ~11.9 ms on CTRL01 (within the 5 s
  enforcement budget) but much costlier than the statistical arm (~63 µs).
- **Not air-gapped.** Guests can reach the Internet for real tests; revert by removing
  the per-zone egress rules in `opnsense_config.lab_rules` and re-provisioning.
- **Country policies.** Real-country enforcement runs on FW01 (ADR-036):
  * inbound is verified only by table read-back, because no real-country traffic
    reaches the lab;
  * outbound covers the client zones only and is proven by an egress probe;
  * countries above 40,000 networks (e.g. US) are refused;
  * existing connections are not killed;
  * geography is as accurate as DB-IP.
- **GNS3 canvas** is a desktop GUI — organised and verified via the API, but not
  captured as a pixel screenshot here.

## Secrets handling

All credentials live under `~/.config/afw/` and are never committed; the sanitized
source archive (`git archive`) contains only tracked files and was scanned to confirm
no keys/tokens/DBs/VM-disks are included.
