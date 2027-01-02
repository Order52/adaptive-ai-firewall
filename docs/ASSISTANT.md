# The chat: ask the AI

**Ask the AI** in the top bar opens a chat beside the page. Say what you want to know or what you
want done, in English or Arabic:

| You write | What happens |
|---|---|
| What is happening right now? | It looks at the mode, the sensors, the active addresses and the restrictions, and answers |
| Why is 10.77.10.40 blocked? | It looks the address up and gives the recorded reasons |
| Block China for 10 minutes | A card with the safety check's verdict; **Block it** or `yes` applies it |
| Slow down 10.77.10.40 | The same, for one address |
| Unblock it · approve what the AI proposed · switch to assisted mode · run the SQL injection test | One card each |

## What it can and cannot do

- **It cannot change anything.** The language model has tools that read and tools that prepare a
  card. A card is carried out by your click, or by a plain `yes`, through the same request as every
  button on the page: your own token and role, the same safety check, the same time limit, the same
  audit entry (reason: *asked in the chat*).
- **The card is the truth.** Its words come from the checked action, not from the model. If the model
  understood "Chile" where you wrote "China", the card says Chile.
- It restricts an address only if you wrote it, or the firewall already dealt with it. An address that
  only the model wrote is not taken. A card for a protected address carries the safety check's refusal and no button.
- It cannot edit firewall rules, open or close ports, switch the firewall off, or see tokens.
- A new message cancels a card you did not confirm, so a `yes` never means an older one. If several
  cards are waiting, each needs its own click.
- It does not change a restriction that is already in force: the card says until when it lasts. End it
  first, then ask again. If part of a request could not be prepared, the chat says which part.
- A country block is confirmed by the firewall about 20 seconds later; the card follows it.
- The conversation is kept in the open page only. Reloading or signing out ends it.

It is a small model. On 42 questions it had never seen it did the right thing 40 times and prepared
a wrong card twice ([RESULTS.md, section 11](RESULTS.md)), so **read a card before you confirm it**. Its
*answers* are its own words; for anything important, look at the page itself.

## Where it runs

```
your browser ── https ──> controller (CTRL01) ── its own loopback ══ SSH ══> llama-server on the lab host
                          tools, safety check                                Qwen3-8B on the graphics card
```

Nothing you write leaves the lab. The model's service has no network at all (`PrivateNetwork=yes`): it is
reached through one socket file, by local programs that know its key. It runs as its own throwaway user
and sees neither home directories nor tokens. The host's firewall lets nothing in from the lab, and this did
not change that: the SSH connection goes out from the host.

## Installing it on the lab host

Needs a graphics card with 8 GB and about 6 GB of disk. It downloads two files and stops if either is
not exactly the expected one:

| File | From | Size | Licence |
|---|---|---|---|
| `Qwen3-8B-Q4_K_M.gguf` | huggingface.co/Qwen/Qwen3-8B-GGUF (the model's makers) | 5.0 GB | Apache 2.0 |
| `llama-b13895-bin-ubuntu-vulkan-x64.tar.gz` | github.com/ggml-org/llama.cpp | 33 MB | MIT |

```bash
sudo bash lab/host/assistant/install.sh            # again at any time; it only does what is missing
uv run --offline afw lab deploy --limit ctrl01     # tells the controller about it
```

Without it everything else works, and the chat says that it is not set up.

| Problem | Look at |
|---|---|
| "The assistant is not running" | `systemctl status afw-assistant afw-assistant-link` on the host |
| It stopped answering after a change of the key | deploy again, so that the controller has the same key |
| Is a new model or prompt better? | `uv run python scripts/eval_assistant.py` and compare with RESULTS.md |
| Remove it | `sudo bash lab/host/assistant/install.sh --remove`, then deploy after deleting `~/.config/afw/tokens/assistant.key` |
