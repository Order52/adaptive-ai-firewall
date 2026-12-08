# ADR-050 promotion review packet (for a human reviewer, not an automatic action)

This is a review document, not a promotion. **Nothing in this packet calls
`/api/learning/challenger/{id}/promote` or any other state-changing endpoint.** It exists so a
human reviewer has, in one place, exactly what would be promoted, exactly what it must still
pass, and exactly how to undo it if it goes wrong -- per `docs/AWARD_READINESS.md` §3b, steps 1-5,
which this packet does not shortcut.

## What is promoted

Not the offline analysis scripts (`scripts/award/e12_adr050_masked_guard.py`,
`e13_adr050_a1_live_retest.py`) -- those never touch production state. What would be promoted,
once built (§3b step 1-2), is a new `Detector` implementation: a masked `HalfSpaceTreesDetector`
(the four `SENSITIVE` features -- `auth_fail_frac`, `client_err_frac`, `distinct_usernames`,
`login_rate` -- replaced by their frozen calibration-split medians before scoring) **OR'd with** a
frozen `SensitiveFeatureGuard` (flags if any `SENSITIVE` feature exceeds the trusted profile's own
`q99`, the same bound `sensitive_probes()` already uses). It replaces the plain `HalfSpaceTrees`
challenger inside `OnlineChallenger`; `RobustStatsDetector` and `IsolationForestDetector` are
unchanged, and the gate itself (`challenger_gate.py: evaluate_challenger`) is unchanged -- it is
being asked to evaluate a different detector, not relaxed.

## What it must still pass before a human can promote it

1. The same `evaluate_challenger` gate, run against the *production* object (not the offline
   reconstruction) -- `min_learning`, `holdout_not_learned`, `ledger_clean`, `holdout_size`,
   `benign_fpr_not_worse`, `attack_recall_regression`, `sensitive_invariance`. No check is
   skipped, relaxed, or replaced for this candidate.
2. A fresh measurement, not the offline/live-retest numbers in
   `artifacts/evidence/award-2026-12-08-adr050/` or `-hardtests/` reused as-is -- the production
   object's `score()` must be proven to behave identically to the analysis scripts' reconstruction
   (same inputs, same outputs) before those numbers can be trusted for it.
3. **New, from the 2026-12-08 hard tests**: any live wiring must route guard flags through the
   existing AUTH-evidence corroboration/independence logic (`inference.py: _independent_of`,
   ADR-027) -- a guard flag is not itself a restriction, exactly as a plain HST flag is not. The
   household/shared-address check in `artifacts/evidence/award-2026-12-08-hardtests/README.md`
   found the guard flags 6.6-8.2% of real household windows at the raw-detector level; a reviewer
   must confirm, on the production object, that corroboration still suppresses these the same way
   it already suppresses the plain HST's much higher (86-89%) raw flag rate on the same data (0 of
   thousands of real legitimate logins refused, already confirmed for the live login controls).
4. **Known, accepted limitation, not a blocker but something the reviewer should see stated
   plainly**: the guard gives zero additional protection against the colluding-source poisoning
   already quantified (`artifacts/evidence/award-2026-12-08-hardtests/README.md` (b)) -- poison
   windows are built to avoid the sensitive-feature channel entirely, by construction, so this
   design was never going to close that gap, and does not claim to.
5. Reviewer sign-off (`reviewer`, `note` on `promote()`) with this packet attached or linked in
   the sign-off note, so the decision is traceable to what was actually checked.

## Rollback path, if it is promoted and misbehaves

Promotion is not a one-way door by design (`services/challenger.py`): `promote()` always opens a
**probation** window (`Probation`, `until = now + probation_s`, `baseline_rate` = the
evaluation's own challenger FPR or the configured target, whichever is higher) before the new
model becomes the sole active one, and the previous champion is only marked `RETIRED`, not
deleted -- its artifact stays available. `rollback(app_id, actor, reason)` reverts to it
immediately; the existing automatic-rollback check that already runs against probation
(`_rollback(..., automatic=True)` path) is unchanged by this design and would apply to the ADR-050
detector exactly as it does to any other candidate. No new rollback mechanism needs to be built --
this is the one reason step 2 (wrapping the design as a real `OnlineChallenger`-compatible object)
is required before promotion is even meaningful: without it, there is no "the new model" for
probation and rollback to apply to.

## What this packet is not

Not a promotion. Not a claim that steps 1-2 of §3b are done (they are not: as of 2026-12-08 the
design exists only as read-only analysis code, per finding 10 in `docs/AWARD_READINESS.md`). A
human reviewer reading this packet still needs the production class and wrapper built, evaluated
fresh, and only then can meaningfully sign off.
