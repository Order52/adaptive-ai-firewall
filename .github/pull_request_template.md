## What and why

<!-- One or two sentences. Start with the task key if there is one. -->

## How it was tested

<!-- What you ran and what happened, including failures. Link the report in docs/qa/ or the evidence folder. -->

## Not covered

<!-- What was not tested, or can still go wrong. "Nothing" is rarely true. -->

## Checklist

- [ ] `uv run ruff check src tests` and `uv run ruff format --check src tests` pass
- [ ] `uv run mypy src` passes
- [ ] `uv run pytest tests/unit tests/integration` passes
- [ ] No secrets, tokens, or lab credentials in the diff
- [ ] Docs updated (and `CHANGELOG.md` under **Unreleased**) if behaviour changed
- [ ] Safety invariants unchanged (`docs/SECURITY_AND_LIMITATIONS.md`), or the change is explained here

<!-- Reviewers: write your feedback here in the pull request, and a short reason when you approve. -->
