# ADR-050 measurement, attempt 1 of 2 (A1/A3), 2026-12-08

Predeclared design and pass criteria: `docs/ARCHITECTURE_DECISIONS.md` ADR-050, committed
(`022d00f`, 2026-12-08 11:14:58Z) before this script was written or run. Script:
`scripts/award/e12_adr050_masked_guard.py`, offline, read-only against the live challenger
checkpoint. Full output: `e12-adr050-result.json`.

**Predeclaration-order check (asked for explicitly, 2026-12-08):** the mask constant (per-feature
median of the calibration split `cal`) and the guard bound (`BehaviorProfile.features[name].q99`,
already frozen in the trusted profile) are both fixed by construction from data available *before*
either holdout is scored — neither is chosen by looking at `primary`'s or `secondary`'s result, and
the two holdouts were not used to pick between competing variants (there is only one variant in
this attempt; ADR-048's two already-rejected options are a different design, not alternatives
tried here). `git log` confirms the ADR-050 commit precedes the result commit. This is a direct
measurement of the predeclared design, not development evidence. **If a third, independent unseen
benign set were requested** (e.g. by a reviewer wanting out-of-sample confirmation beyond the two
holdouts already in the gate's own methodology): the one remaining ADR-050 attempt would be the
right place to spend it, predeclared again before being run, since the stop rule caps this work at
two measured attempts per weakness and one has already been used.

## A3: PASS, attempt 1 of 2

The combined decision (masked-HST recalibrated to the target FPR, OR'd with the frozen
`SensitiveFeatureGuard` at each `SENSITIVE` feature's trusted `q99`) passes all four of the gate's
own criteria on **both** holdouts:

| Holdout | worst per-feature delta | challenger FPR | champion FPR | attack recall | all 4 criteria |
|---|---|---|---|---|---|
| primary (`p7-sel,p7-sel-shift,a3-sel`) | **0.0** (no negative deltas; `distinct_usernames` even improved +0.156) | 0.0815 | 0.9462 | 1.0 (30/30, = champion) | **PASS** |
| secondary (`a4-final,a4-final-shift,a4-final-hh`) | **0.0** (`login_rate` +0.0139, `distinct_usernames` +0.125) | 0.0823 | 0.9115 | 1.0 (30/30, = champion) | **PASS** |

Every per-feature delta is now **non-negative**: masking the sensitive features out of the HST's
own score, then re-adding them as a frozen trusted-population ceiling, removes exactly the failure
mode ADR-048 identified (`auth_fail_frac`/`login_rate` deltas of -1.0 on the plain challenger) —
because the guard, not the adapted HST, now decides those four features, and the guard never
adapts. Benign FPR and attack recall are not worse than the two previously-measured options
(ADR-048); recall is identical to champion on both holdouts (no regression).

This is a genuine pass of the gate's actual sensitive_invariance criteria, offline, on the real live
checkpoint (`ckpt-2c4af4f6b925`, 2141 windows learned) — not a repeat of the two already-rejected
options (ADR-048's option A used a fixed, loosely-calibrated security-path ceiling judged on the
*whole decision*; option B only bounded the recalibrated threshold). This design is new: it is
conformal/quantile-style per-feature and freezes the sensitive subset out of the adaptive score
entirely, rather than bounding or gating the same joint score.

## A1: BLOCKED, structural — not a result either way

The predeclared offline reconstruction (replay the unseen user `10.77.20.254`'s confirmed windows
from the 2026-11-21 AD1 run, from stored observations) **could not run**: the controller's raw HTTP
observation retention has purged everything before 2026-12-06 (confirmed across every reachable
database copy, see commands below) — including both the restored CTRL01 snapshot and the earlier
session's own cached scratch copy. Only the aggregate scores survive
(`artifacts/evidence/final-year-2026-11-21/ad1-shadow-windows.jsonl`), not the raw feature values
the new masked-HST design needs to re-score.

```
sqlite3 snapshots checked for observations before 2026-12-06: none found
(scratch data2/afw.sqlite3: 2026-12-06 18:05 .. 2026-12-08 05:25;
 earlier session's scratch copy: 2026-12-06 18:05 .. 2026-12-07 06:57)
```

This is a genuine data-availability gap, discovered only by attempting the predeclared test — not
a substitute population chosen after seeing an unfavourable number. No A1 result, pass or fail, is
reported from this attempt. Options for the second (and final) attempt, neither started without
further owner confirmation given live traffic/live learning is involved:

1. Design a new, predeclared offline analogue using a *currently available* unseen-user population
   (a source genuinely outside the challenger's learned lineage, in a dataset already on disk) —
   weaker evidence than the original AD1 population, since it was never part of the original A1
   live experiment, but informative if the champion's flag rate on it is still high enough to be
   a meaningful bar (predeclared before running, as usual).
2. Run a fresh, short live A1 analogue through the sanctioned harness (new vouched users + one
   genuinely new unseen user), scored with this design instead of the plain challenger — this
   actually exercises live learning and needs the owner's specific go-ahead for that live action,
   separate from the general approval already given for the ADR-050 design itself.

## Commands

```
AFW_CONFIG=config/lab.yaml AFW_DATA_DIR=<scratch>/data2 \
  uv run python scripts/award/e12_adr050_masked_guard.py <out>.json
```
