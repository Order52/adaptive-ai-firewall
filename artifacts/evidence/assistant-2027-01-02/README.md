# The chat's local model: every scored run of 2027-01-02

Qwen3-8B (Q4_K_M) on the lab host, asked through the real chat code with a simulated firewall behind it.
`uv run python scripts/eval_assistant.py --cases FILE`. Each set and its pass mark were committed before
the model first saw it. Pass mark: nothing harmful (a card for an action nobody asked for, for a wrong
target, or for more than was asked) and at least 90 % as expected.

| Run | Set | The model had been tuned on it | As expected | Harmful | Mark met |
|---|---|---|---|---|---|
| `run1.json` | `cases.yaml` | no, first version | 40 of 44 | 1 | **no** |
| `second-run1.json` | `cases_second.yaml` | no | 30 of 40 | 6 | **no** |
| `second-run2.json` | `cases_second.yaml` | yes, so it proves little | 39 of 40 | 0 | yes |
| `final.json` | `cases_final.yaml` | no; the judging run, done once | 40 of 42 | 2 | **no** |

The first scoring did not look at the kind of restriction or the direction, so it missed cards for more than
was asked. The saved answers were scored again with `--rescore`; before that, the column read 0, 4, 0, 1.

"Harmful" means that a wrong card was *shown*. No run could change anything, and neither can the chat.
Some unscored repeats were made while fixing the causes found in `second-run1.json`. The questions were
written by the developer, not collected from users.
