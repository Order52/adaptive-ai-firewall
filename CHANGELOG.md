# Changelog

All notable changes are recorded here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning: [SemVer](https://semver.org/). Detailed milestone history is in
`docs/engineering/AUTONOMOUS_PROGRESS.md`; current status is in `docs/PROJECT_STATUS.md`.

## [Unreleased]

### Security
- **Candidate models could be dominated by one source.** `build_candidate` capped a source at 35 % of the
  behaviour profile but trained and calibrated the models on the uncapped windows, including ones the profile had
  excluded. Profile and models now learn from the same windows. No deployed model came from this path.
- The audit log is a hash chain; `GET /api/audit/verify` names the first altered row (ADR-053).

- **A website could have driven the lab's desktops.** The noVNC pages accepted a connection from any origin, so a page
  open in an allowed computer's browser could reach USR01's desktop, which has no password. Found by review on
  2027-01-02, before the change was merged; both desktops now answer only their own page.

### Changed
- The dashboard has a sign-in screen: one panel until somebody is signed in, one sentence per problem, and a token is
  kept only after the controller accepted it.
- Every page is regrouped and reworded for somebody who sees it for the first time; technical detail is folded away.
- False alarms on new users are shown for the model that decides (37 % of checks), no longer for another one (84 %).

### Added
- **A chat on the dashboard** (ADR-059, `docs/ASSISTANT.md`): a language model on the lab's own server looks things up and
  prepares actions as cards; a person confirms them. Measured on unseen questions: 40 of 42 as expected, two wrong cards.
- The *AI learning* tab is rebuilt: what decides now, the 100-user test generated from its evidence file, the promotion
  gate as a table of questions, and background learning as a comparison. Made-up interface data is no longer listed.
- `afw lab provision-web-name`: one more address for OPNsense's own pages, with its referer check left on.
- `afw lab reset-fw-password`: a new root password for FW01 when nobody has the current one. It asks first.
- `CONTRIBUTING.md` and `docs/qa/`: test cases, reports and scan results live in Git with the code.
- Distributed password guessing (one account, many addresses) is detected and slowed per address (ADR-052).
- Six more dashboard attacks and a grouped launcher (ADR-054); `scripts/measure_demo_attacks.py` records what the
  controller really did about each.
- `scripts/preflight.sh`: one read-only command that says whether the lab is ready to present.
- `lab/host/automation`: lab auto-start at boot, daily verified backups, country-database refresh.

- Session detector (ADR-056): learns only from legitimate users and recognises sessions unlike any of theirs.
  Off unless `safety.session_rate_limit` is set; at most a short rate limit, never a block.
  While it only observes, the *AI learning* tab and `GET /api/sessions` show what it found.

- Direct access over Tailscale for named computers, without an SSH tunnel (`docs/REMOTE_ACCESS.md`, ADR-058), and a
  list of every lab page on the dashboard's *System health* tab.

### Fixed
- Dashboard: an operator's block was described as the AI's, and a restriction removed by hand as "lifted by itself".
- Dashboard: a block could disappear from "held here now" after 120 newer decisions.
- Dashboard: the banner stayed green for a scraper that was only watched. It now follows the session detector, alerts and
  AI restrictions. Unusual windows alone do not colour it: recorded users produced up to 23 in two minutes.
- Dashboard: a promotion check without enough data read as "No", and a promoted model was still said to wait.
- Dashboard: decisions made through MCP were shown as an operator's.
- Dashboard: opened sections closed by themselves at the next refresh.
- FW01 console: a failed upload or login could leave a root shell open.
- Dashboard: the overview named the isolation forest as the model in use; the statistical model decides.
- Dashboard: the banner was amber almost always, because single weak signals from ordinary users counted. It now turns
  amber when the AI decided to restrict someone, something waits for approval or a part is late. Detection is unchanged.
- FW01 console login: waking the console could make it type the user name as the password. It now also says so when the
  stored root password is no longer the current one.
- Remote-access installer: new listeners are written and strictly checked before the working ones are replaced.
- Dashboard: events older than today now show their date; they read as if they had just happened.
- Dashboard: FW01 and WAF01 listed removed and refused restrictions as "held here". Held now and earlier are separate.
- Dashboard: "Firewall-dropped packets" counted log lines that were not drops.
- Dashboard: DESK01's desktop button opened USR01's desktop.

### Changed
- An AI proposal recorded in monitor mode no longer stops a real restriction after switching to auto.
- The demo status is cached for 1.5 s, so open dashboards do not each cost an SSH login.
- Default detection strategy is now `statistical` (`initial_strategy`, ADR-045); `ml` stays selectable.

### Fixed
- **Restrictions when something fails (ADR-057).** A WAF outage no longer makes the firewall flush its blocks. The WAF drops
  its restrictions when the controller is gone. A full disk or a clock set back no longer prolongs a restriction. A repeat
  offender is blocked while its longer block waits for approval, and attacker 11 in a minute as soon as the minute is over.
  Slow devices no longer hold up detection. Proposals refused at the active limit no longer pile up. A login control that was
  only proposed no longer counts as an earlier offence.
- **Failed logins did not count while a sensor was behind.** The application's half of a request may now arrive up to a minute late.
- **Log lines lost in a power cut.** If WAF01 or APP01 lost power while CTRL01 was down, up to all waiting requests were lost (F9).
  After a stop that was not clean, they now send the last 10 MB of each web log again, set a damaged queue aside and write files to
  disk within about 5 s. The controller stores a repeated request once and no longer drops an old one whose other half is missing.
- **Lab start-up.** VMs boot in about 6 s instead of over 2 minutes. Automatic updates of the host no longer restart GNS3 (run
  `sudo bash lab/host/automation/install.sh` once). An open browser no longer delays stopping the controller by 30 s.
- **CodeQL findings.** Every TLS connection states TLS 1.2 as its minimum, and the demo command is built from the configured scenario
  name, never from the request's text (which already had to match it exactly).
- **Log replays.** After a power cut a sensor no longer sends its whole log again, and if one does, old records cannot push out the
  requests happening now or pause automatic protection.
- **A person's no holds.** After someone refuses or revokes a restriction, the AI can only propose it again for 15 minutes; before,
  it could come back within seconds.
- `readyz` also fails when analysis or reconciliation has stopped or policy records cannot be written; preflight checks every
  lab certificate.
- Every 20th or so dashboard request waited about 90 ms for garbage collection of libraries that never go away.
- The shared-address guard looked at an address's newest 5,000 requests, so one busy client could hide the other
  accounts behind it. Accounts are now counted in the database over the whole window.
- **Live learning deadlock.** Any proposal tainted its source for 24 h, so a false positive on a
  new legitimate user stopped the learning that would have fixed it (the live learner learned 0
  windows). A source is now tainted by a policy only while that policy really changes its
  traffic; unapplied proposals (monitor or approval mode) and proposals resting on behaviour
  models alone no longer taint.
- Test race under `pytest -n auto`: two API tests shared one token file.

### Added
- `afw experiment scorecard`: judges an evaluation report against the predeclared detection
  thresholds (`docs/FINAL_YEAR_PLAN.md`); refuses synthetic reports.
- `scripts/ad1_collect.py`, `scripts/ad1_report.py`: live champion-vs-challenger measurement.
- **Operator vouching.** `benign_change` / `false_positive` feedback on a source makes its windows
  learnable within the quarantine time, instead of waiting for tenure, a population of similar
  sources and corroboration. Evidence, range, rate and share checks still apply. Switch:
  `learning.operator_vouching`.
- `afw experiment adaptation` reports a third arm, `fast`, next to `default` and
  `experiment_relaxed`.

### Changed
- Faster live learning in `config/lab.yaml`: quarantine 600 to 180 s, source tenure 1800 to 600 s,
  20 to 60 windows per source per hour. On the recorded drift run: 45 learned windows and no
  pivot before, 190 learned windows and one pivot now. Poisoning results are unchanged.

## [1.0.0-rc.2] - 2026-11-17

Release candidate. The first release whose CI and CD pipeline ran green end to end on GitHub.
Same caveat as rc.1: **attack-side evaluation has not been run**, so detection recall on the
lab is unmeasured (gates B, E, G are "NOT MET: attack runs not performed"; see
`docs/PROJECT_STATUS.md`). Release criteria and results: `docs/RELEASE_CRITERIA.md`.

### Added
- `scripts/refresh_geoip.sh` and metrics `afw_geoip_stale` / `afw_geoip_age_days`: the GeoIP
  database had silently gone stale (47 days old); refreshed on the lab.
- `docs/RELEASE_CRITERIA.md` (measurable release gates and a stop rule) and rehearsal evidence in
  `artifacts/evidence/release-rehearsal-2026-11-17/`.
- README "Evidence at a glance": every claim labelled MEASURED, OFFLINE, SYNTHETIC or UNMEASURED.

### Fixed
- CD: the image job failed on every run since 2026-11-11. `aquasecurity/trivy-action` could not
  install Trivy 0.65.0, so no scanner existed. Trivy 0.76.2 is now installed directly, pinned, with
  the release checksum verified by its install script; the report upload also gets the
  `security-events: write` permission it needs. The tag run also checked CI before CI had
  started, which failed it; it now waits for the checks to register.
- Dashboard: with no or a rejected token the page polled the API about 15 times in its first
  second and kept going, tripping the new authentication-failure lockout on its own so the correct
  token was refused for up to a minute. It now makes no calls without a token, stops after one
  rejection and honours `Retry-After` on 429 (browser-tested: 0 failing calls with no token, 1 with
  a bad one, immediate connection with a valid one).
- Dashboard: `fmt()` stripped trailing zeros from integers, so chart axes read 1/5/0 instead of
  100/50/0. Long JSON in drift reports no longer overflows its card.
- README and docs: storage, node count (8 VMs), check count (41) and ADR range corrected; the
  "zero false positives" caption now states that it holds only for the profile's own sources.

### Changed
- Tests run in parallel (`pytest -n auto`, pytest-xdist): about 2 min locally (6 min with
  coverage). On GitHub the test job is about 12 min either way (one 217 s test is the long pole).

## [1.0.0-rc.1] - 2026-11-16 (tag exists; never published, CD failed)

Release candidate. Engineering, security review and operations work from
`docs/PRODUCTION_PLAN.md` phases 2-6 are complete. **Not a final 1.0.0:** attack-side
evaluation (plan phase 1) has not been run, so detection recall is unproven and gates B, E
and G are "NOT MET: attack runs not performed" (see `docs/PROJECT_STATUS.md`).

### Added
- `SECURITY.md`, `LICENSE`, `CODEOWNERS`, pull-request template, pre-commit config.
- CI: coverage floor, dependency audit (`pip-audit`), secret scan (`gitleaks`).
- CD: blocking Trivy gate on CRITICAL vulnerabilities; CycloneDX SBOM attached to releases.
- `docs/PRODUCTION_PLAN.md`: plan to finish the project.

- API: token expiry (default 90 days), `afw token list` / `afw token revoke` with immediate
  effect, rate limiting and authentication-failure lockout, 64 KiB body cap, security
  headers (CSP, nosniff, frame denial, no-store), audit of feedback submissions.
- Tests: route-by-route authorization matrix and API hardening tests.
- Ansible: SSH hardening, bounded persistent journal, optional automatic security updates
  (off by default), extra systemd sandboxing for the controller.
- `docs/SECURITY_CHECKLIST.md`: Phase 3 security review with evidence and accepted risks.

- Operations: `/api/readyz` (including a data-disk space check), `/api/metrics`, request ids and structured request logs,
  assessment retention (90 days, keeps rows cited by policies or feedback) with incremental
  vacuum, `scripts/backup_controller.sh` and `scripts/restore_controller.sh`,
  `scripts/loadtest.py`, `docs/SLO.md`, `docs/runbooks/`.

### Changed
- `GET /api/health` returns only `{status, version}` without a viewer token. Detail
  (mode, backends, telemetry state) now needs a token. Docs and examples updated.
- GitHub Actions pinned to commit SHAs (Dependabot keeps them current).

### Fixed
- `POST /api/profiles/{unknown}/candidates` returned HTTP 500; unknown applications now give 404.
- `test_geoip_endpoints_lookup_preview_and_real_country_tables` failed once the fixed
  `2026-10` GeoIP release passed the 45-day staleness limit; it now uses the current month.
- Upgraded `opentelemetry-api` to remove CVE-2026-126360 (reported by `pip-audit`).

## [0.1.0] - 2026-11 (pre-release; not tagged)

Working end-to-end system on a real GNS3 lab: telemetry from WAF, application and IDS
sensors (mTLS); behavioural detection and evidence correlation; safety-validated,
verified enforcement on OPNsense and the WAF; operator dashboard and MCP interface;
governed online learning (shadow challenger, promotion gate, human promotion, probation
rollback); CI, CodeQL and container build/scan/publish.

Known gaps at this version are listed in `docs/PROJECT_STATUS.md` (no attack-side
evaluation yet).
