# Working on this project

Work counts as done when it is merged, tested on the live lab where it matters, and written down here.

## Everything goes in Git

| What | Where |
|---|---|
| Code and its tests | `src/`, `lab/`, `tests/` |
| QA test cases and test reports | `docs/qa/` |
| Scan results | `docs/qa/` (a dated summary); full results stay in GitHub's Security tab and CI logs |
| Measurements and raw results | `artifacts/evidence/<topic>-<date>/` |
| Research notes, experiments, negative results | `docs/engineering/` |
| Decisions and their reasons | `docs/ARCHITECTURE_DECISIONS.md` |

Never commit passwords, tokens, keys or anything from `~/.config/afw/`.

## Branches and commits

- Small and regular: a commit or a report every day or two, not one large one at the end.
- A branch is named for its topic, for example `access/mac-dashboards`. If the work has a task key, the branch and
  the commit messages start with it.
- Learning and experiments go on `rd/<topic>`. They are not meant for production and are not merged as they are:
  what proves useful gets its own branch.
- Everything reaches `main` through a pull request with GitHub's checks green.

## Reviews are written down

- Feedback goes in the pull request: comments on the lines, and a short reason with every approval.
- Something agreed in conversation gets a one-line note in the pull request afterwards.
- A review by an AI assistant is labelled as one. It does not replace a teammate's approval.

## Before you ask for a review

```bash
uv run ruff check src tests && uv run ruff format --check src tests && uv run mypy src
uv run pytest tests/unit tests/integration -n 6
```

If it touches the lab, also run `AFW_LAB=1 uv run pytest tests/lab` and `scripts/preflight.sh`. Report failures as
they are: a threshold is never changed after seeing a result.
