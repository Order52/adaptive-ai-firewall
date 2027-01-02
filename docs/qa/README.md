# QA

Test work lives here, next to the code it tests (see `CONTRIBUTING.md`).

| File | What it is |
|---|---|
| [`TEST_CASES.md`](TEST_CASES.md) | What is tested, what should happen, and whether a person or a script does it |
| `REPORT_<date>.md` | One test report: the build, what was run, what happened, what was found, what was not tested |

Raw results stay in `artifacts/evidence/`; a report links to them. Problems found go in the report even when they
are fixed the same day.

## Running everything

```bash
uv run pytest tests/unit tests/integration -n 6                  # software only, about 2 minutes
AFW_LAB=1 uv run pytest tests/lab                                # the real firewall and WAF
scripts/preflight.sh                                             # is the lab ready? read-only
uv run --with playwright python scripts/verify_requirements.py --browser --live-demo --full
```

```bash
uv run python scripts/eval_assistant.py --cases tests/assistant/cases_final.yaml   # the chat's real model, 1.5 minutes
```

The requirements check starts a real attack from the dashboard, switches the AI to *auto* and back to *monitor*, and takes
about 20 minutes. Nobody else should use the lab meanwhile. Run one at a time.

## Writing a report

Copy the last report. Keep these four parts: **build** (commit), **results** (with numbers and links), **found**
(every problem, fixed or not) and **not tested**. A report without the last part is not finished.
