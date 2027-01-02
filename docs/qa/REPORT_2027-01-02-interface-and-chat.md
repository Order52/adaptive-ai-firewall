# Test report, 2027-01-02 (second): clearer interface and the chat

## Build

Branch `ui/clear-interface`. Commit `456a621`, deployed to CTRL01. Later commits on the branch hold only
this report, its evidence and documentation.

## Results

| What | Result |
|---|---|
| Unit and integration tests | 907 passed, 0 failed |
| Lint, format and types | ruff clean; mypy clean on 124 files |
| Complete requirements check, with a real attack | 54 of 54 passed, demo 192 s ([run 6](../../artifacts/evidence/requirements-2027-01-02-run6/)) |
| Sign-in: signed out, empty, wrong token, too many attempts, controller off, offline, expired (U9) | One sentence each; a wrong token is not kept |
| Every page, dark and light, ten widths from 320 to 1920 | No script error, nothing wider than the screen (U1) |
| Header and chat panel at 32 widths, chat closed and open | Nothing wider than the screen; keyboard focus returns to the message box or the button |
| China blocked and released through the chat on the real firewall (C1) | In force after 21 s: a connection to a Chinese address was blocked, another one worked. Removal confirmed after 25 s |
| The same order in Arabic, answered with "no" | Card shown, nothing changed |
| A viewer asks for a block (C4) | "Your token may not do this. It needs an operator token." |
| The model's service stopped (C9) | The chat says it is away, the page works, *Try again* brings it back |
| **42 unseen questions to the real model (C8)** | **40 as expected, two wrong cards. The pass mark (no wrong card) was not met** |
| Sign-in page on the owner's computer | Only the sign-in panel is shown, nothing wider than the screen |
| Text contrast on all 8 pages, both themes, from the drawn colours | Lowest 4.58:1, the limit is 4.5:1 |
| Ready to present (`scripts/preflight.sh`) | Yes: audit log intact, 41 of 41 isolation checks, nothing left blocked |
| Secrets in the changes of this branch | None found |

## Found

| Found | Effect | Fixed by |
|---|---|---|
| The model copied the description of an earlier card instead of acting | "Now the same for Vietnam" did nothing | It is told its earlier actions as actions |
| It prepared cards for questions ("what would happen if I blocked China?") | Cards nobody asked for | A first step decides order or question; for a question the preparing tools are not offered |
| "Block 10.77.10.0/24" became a block of 10.77.10.0 | A wrong target | A range never counts as an address that was mentioned |
| The model server grew to its 4 GB limit and was restarted | An answer was lost; without the limit, the lab would have been short of memory | Its prompt cache is capped |
| One "yes" confirmed every waiting card | A wrong card next to a right one would have gone through | Several cards need several clicks |
| Waiting questions could have used up the API's workers | The dashboard would have stopped answering | At most three at a time |
| A two-way country block stayed "not yet verified" for ever | The card looked unfinished although the firewall had confirmed the rule | It says what was checked and what cannot be |
| "84 %" false alarms on new users belonged to a model that does not decide | A wrong figure on the page and in two documents | The deciding model's 37 %, tied to its evidence file by a test |

### By an independent review

A second AI read the finished chat, tried to break its promises and reproduced what it reported. It found no way for the
model to change anything. It found these, all fixed, each with a test:

| Found | Effect | Fixed by |
|---|---|---|
| Asking for longer while the same block is in force does nothing, and the card reported success | The block would have ended earlier than the person believed | The card says until when it is in force and offers no button |
| An address that only the model had written counted as mentioned | "Do you mean 10.77.10.44?" and "yes" could block an invented address | Only what the person wrote counts, or an address the firewall dealt with |
| Part of a request could be dropped without a word | "Block this and unblock that" looked complete | The chat says what was not prepared |
| Approval cards had neither the duration nor the safety check's verdict | Less than the decision needs | Both are shown |
| A test attack that did not start was reported as starting | A wrong success | The error is shown |
| The model's service could reach the host's name server and console ports | A way out, if the model server itself were attacked | It has no network any more |
| The scoring did not count "blocked too much" as harmful | One wrong card in the results instead of two | Scoring corrected, saved runs scored again |
| A message sent during an action was refused with a raw error; "why blocked?" gave today's reasons; removing the chat left its key on CTRL01; a hidden character in a token read as "controller does not answer" | Confusing | Fixed |

Also found by checking widths next to every layout change, not only at the usual sizes: with the new button the header was
up to 52 px too wide on windows of 701 to 920 px. Fixed; 32 widths checked with the chat open and closed.

## Every run of the requirements check

| Run | Build | Result |
|---|---|---|
| [5](../../artifacts/evidence/requirements-2027-01-02-run5/) | `cfbb2fd` | 50 of 54. R7.1 and R7.2: one line too long. R5.5, and with it R9.3: the check read the USR01 panel before its table had loaded. Both fixed |
| [6](../../artifacts/evidence/requirements-2027-01-02-run6/) | `456a621` | 54 of 54 |

An earlier start was stopped during its test suite, before it touched the lab, because the review's fixes replaced that
build.

## Not tested

- **The chat with real people.** Its questions were written by the developer.
- Whether the *wording* of its answers is always right. Cards are checked; answers only by patterns.
- The pages on a real phone; narrow widths were tested in a desktop browser.
- A reboot of the host with the model's service installed.
- From the earlier report: real users, and a login to OPNsense through Tailscale by a person.
