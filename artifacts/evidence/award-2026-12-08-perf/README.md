# Ingest and detector profiling, 2026-12-08

Predeclared constraint (item 3 of the owner's 5-item scope): cheap, safe wins only
(batching, avoiding repeated allocations, vectorizing, caching); no threshold or decision
changes; prove output equivalence with tests; report before/after numbers. `cProfile` on
`scripts/loadtest.py ingest` (the existing, already-labelled synthetic-capacity harness,
`docs/SLO.md`) at 2000 and 3000 req/s, plus a focused micro-benchmark of the detector-scoring
path (which `loadtest.py ingest` explicitly excludes -- no profile is loaded in that harness,
by design, so it cannot exercise detector cost at all).

## Finding 1: observation inserts were one SAVEPOINT + one INSERT per row

`SqlEventRepository.add_observations` (`src/afw/persistence/repositories.py`) inserted each
`HttpObservation` individually, inside a nested SAVEPOINT, to catch `IntegrityError` on a
duplicate `request_id` (idempotent replay) and skip it without aborting the rest of the batch.
At 2000 req/s this dominated the cProfile trace (`sqlalchemy.engine.base.execute`, 48 806 calls,
3.8s cumulative of a 16.0s run).

**Fix:** pre-check which `request_id`s in the batch already exist with one `SELECT ... IN (...)`,
then insert the rest in **one** batched `INSERT` (SQLAlchemy executemany). Falls back to the
original per-row SAVEPOINT path only if the batched insert itself raises `IntegrityError`
(duplicate ids *within* the same batch, or a genuinely concurrent racing insert) -- so the
idempotent-replay guarantee is unchanged, just reached by a cheaper path in the common case.
Proven equivalent by `tests/unit/test_event_repository.py` (new): all-new batch, full replay of
an already-stored batch, a batch mixing new and already-stored ids, and the specific
duplicate-within-one-batch case that exercises the fallback.

**Before/after, `scripts/loadtest.py ingest`, 8s runs, same machine, same seed traffic:**

| req/s | tick p50 (before -> after) | tick p95 (before -> after) | dropped (before -> after) |
|---|---|---|---|
| 2000 | 71ms -> 8ms | 131ms -> 21ms | 0 -> 0 |
| 3000 | 1ms -> 1ms (already shedding) | 1ms -> 1ms | 19000/24000 -> 19000/24000 (unchanged) |

At 2000 req/s (within the documented ~2500 req/s ceiling) tick latency drops roughly 8-9x. At
3000 req/s the pipeline is already past the correlator's join-window capacity and shedding load
(`docs/SLO.md`'s documented ceiling, unrelated to persistence) -- the fix correctly shows **no**
change there, because the bottleneck at that rate is join-overflow shedding, not the database.
cProfile call count at 2000 req/s: 16.3M -> 8.0M function calls for the same 8s run; the
`add_observations`/SQLAlchemy `execute` path no longer appears in the top-10 cumulative-time
functions at all.

## Finding 2: two detector calls repeated work that had already been done

`loadtest.py ingest` runs with no profile loaded (synthetic capacity only, per its own
docstring), so it cannot exercise detector scoring; this was profiled separately with a direct
micro-benchmark of `InferenceEngine.score`'s per-anomalous-window path against a fitted
`IsolationForestDetector` (the ~11.9ms/row arm `docs/SECURITY_AND_LIMITATIONS.md` already
measured; `n_estimators=200`, `max_samples=256` -- sklearn's per-call overhead, not sample count,
dominates at these row counts, so folding separate single-row calls into one batched call is a
real saving).

1. `Detector.explain()` recomputed `base = score(row)` even though every caller
   (`InferenceEngine.score`) had already computed that exact score moments earlier. `explain()`
   now takes that value as an optional `base` parameter instead.
2. `_independent_of()` (ADR-027 corroboration check) issued one single-row `.score()` call per
   evidence combination (up to 3: AUTH, WAF, AUTH+WAF). It now stacks the occluded rows it needs
   to score and makes one batched call.

Both proven equivalent by new tests in `tests/unit/test_evidence_independence.py`:
`test_explain_with_precomputed_base_matches_recomputing_it` (identical `FeatureContribution`
tuples either way) and `test_independent_of_batched_matches_one_call_per_combination` (identical
keys, in the same order, as the original one-call-per-combination logic).

**Before/after, micro-benchmark, `IsolationForestDetector`, N=200 iterations:**

| path | before | after |
|---|---|---|
| `score()` + `explain()` for one anomalous window | 17.99ms | 11.92ms |
| `_independent_of()` for one anomalous window with 2 real evidence combinations to check | ~12ms (2 separate single-row calls) | 6.01ms (1 batched call) |

Neither change alters any score, threshold, or decision: both are proven by equality tests
against the pre-change logic, not just "still passes."

## What was not changed

No threshold moved, no detector retrained, no gate or validator touched. Batching window
features (the third item the owner's scope named) was not found to have a safe win: window
feature computation (`features/windows.py`) already operates on one source's requests per call
and is not re-invoked redundantly anywhere in the hot path; vectorizing it further would change
its interface for no measured benefit, so it was left alone rather than changed speculatively.
