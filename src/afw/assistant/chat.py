"""One chat turn with the local model: it looks things up and prepares actions (ADR-059)."""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

import httpx
import structlog
from pydantic import BaseModel, ConfigDict, Field, model_validator

from afw.api.auth import Principal
from afw.assistant.toolbox import Call, Proposal, Toolbox
from afw.container import Container

log = structlog.get_logger(__name__)
MAX_ROUNDS = 4  # looking up, then acting on it; more means the model is going in circles
MAX_TURNS = 12
MAX_CHARS = 4000  # of conversation: older turns are left out, so that it fits the model's context
WAIT_S = 20.0
BUSY = "The assistant is answering somebody else. Try again in a moment."

SYSTEM = """You are the assistant inside the dashboard of an AI adaptive firewall. You help \
the person who runs it: you look things up and you prepare actions with your tools.

Rules:
- For anything the person wants done, call the matching tool at once. Do not ask for \
permission or for details that have a default: the page asks the person to confirm.
- You cannot change anything yourself. Never say that something was blocked, changed, \
started or ended.
- For questions about the current situation, an address or a decision, call a tool first and \
answer only from its result. Never invent addresses, numbers or reasons.
- If a request has several parts, call one tool for each part.
- If a follow-up is short ("unblock it", "make it 20 minutes"), take the rest from the \
conversation.
- If someone should be restricted but no address is given, call get_status, name the address with \
the highest risk if there is one, and ask whether it is meant.
- If no tool can do it, say so in one sentence and name what you can do instead.
- Answer in the language of the person, in at most four short sentences, in plain words \
without markdown, tables or tool names. Questions that have nothing to do with this firewall \
or network security: say that you only help with the firewall.

How the firewall works: every address that uses the website gets a risk score from 0 to 100, \
from separate kinds of evidence. A high score is not proof. Modes: monitor only watches, \
assisted asks a person, auto acts alone for a few minutes. Every restriction passes a safety \
check, ends by itself, and the lab's own machines can never be blocked. FW01 is the network \
firewall, WAF01 the web firewall, APP01 the car rental website, ATK01 the attacker's \
machine, USR01 the normal users.
You can: show the situation, explain an address, slow down or block an address, block a \
country, end a restriction, approve or reject what the AI proposed, change the mode, and \
start or stop one of the lab's test attacks.
The risk score is a sum of points for evidence, not a probability. Restrictions in auto mode start \
at these scores: """


OUTCOMES = {
    "done": "the person confirmed it, and it was done",
    "failed": "the person confirmed it, but it did not work",
    "not_confirmed": "the person did not confirm it, so nothing changed",
    "refused": "it was refused, so nothing changed",
}


class Past(Call):
    """An earlier card, and what became of it."""

    outcome: Literal["done", "failed", "not_confirmed", "refused"]


class Turn(BaseModel):
    """What somebody said or, for the assistant, the card it prepared."""

    model_config = ConfigDict(extra="forbid")
    role: Literal["user", "assistant"]
    content: str = Field(default="", max_length=1000)
    card: Past | None = None

    @model_validator(mode="after")
    def _one_of_them(self) -> Turn:
        if bool(self.content) == bool(self.card) or (self.card and self.role == "user"):
            raise ValueError("a turn is either text or the assistant's card")
        return self

    def size(self) -> int:
        return len(self.card.model_dump_json() if self.card else self.content)

    def messages(self, n: int) -> list[dict[str, Any]]:
        if self.card is None:
            return [{"role": self.role, "content": self.content}]
        f = {"name": self.card.name, "arguments": json.dumps(self.card.args)}
        return [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [{"id": f"past{n}", "type": "function", "function": f}],
            },
            {
                "role": "tool",
                "tool_call_id": f"past{n}",
                "content": json.dumps({"result": OUTCOMES[self.card.outcome]}),
            },
        ]


class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    messages: list[Turn] = Field(min_length=1, max_length=MAX_TURNS)


class ChatReply(BaseModel):
    text: str  # empty when there are proposals: the page words those itself
    proposals: list[Proposal]
    looked_up: list[str]


class AssistantUnavailable(RuntimeError):
    """The local model is off, busy or not answering. Its text is shown to the person."""


Complete = Callable[[list[dict[str, Any]], list[dict[str, Any]]], dict[str, Any]]


class LocalModel:
    """The language model on the lab host (llama.cpp server), reached through an SSH connection
    that ends on this machine's loopback. No message leaves the lab."""

    def __init__(self, url: str, key_file: Path) -> None:
        self._key_file = key_file
        self._http = httpx.Client(base_url=url, timeout=httpx.Timeout(60.0, connect=3.0))
        self._one = threading.Lock()  # one graphics card: one question at a time
        # Waiting questions hold a worker of the API each, and the dashboard needs those.
        self._room = threading.BoundedSemaphore(3)

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._key_file.read_text(encoding='utf-8').strip()}"}

    def ready(self) -> bool:
        try:
            return self._http.get("/health", timeout=2.0).status_code == 200
        except httpx.HTTPError:
            return False

    def complete(
        self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> dict[str, Any]:
        body = {
            "messages": messages,
            "tools": tools,
            "parallel_tool_calls": True,
            "temperature": 0.0,
            "max_tokens": 400,
            "chat_template_kwargs": {"enable_thinking": False},
        }
        if not self._room.acquire(blocking=False):
            raise AssistantUnavailable(BUSY)
        try:
            if not self._one.acquire(timeout=WAIT_S):
                raise AssistantUnavailable(BUSY)
            try:
                return self._post(body)
            finally:
                self._one.release()
        finally:
            self._room.release()

    def _post(self, body: dict[str, Any]) -> dict[str, Any]:
        try:
            r = self._http.post("/v1/chat/completions", json=body, headers=self._headers())
            r.raise_for_status()
            message: dict[str, Any] = r.json()["choices"][0]["message"]
        except (httpx.HTTPError, OSError, KeyError, IndexError, ValueError) as exc:
            log.warning("assistant_failed", error=type(exc).__name__, detail=str(exc)[:200])
            raise AssistantUnavailable(
                "The assistant does not answer. Everything else on this page still works."
            ) from exc
        return message


def _words(turns: list[Turn]) -> str:
    """The conversation as separate words, so that 10.0.0.1 is not found inside 10.0.0.12."""
    return " ".join(re.findall(r"[\w.:-]*\w", " ".join(t.content for t in turns)))


def _latest(turns: list[Turn]) -> list[Turn]:
    kept: list[Turn] = []
    for t in reversed(turns):
        if kept and sum(k.size() for k in kept) + t.size() > MAX_CHARS:
            break
        kept.insert(0, t)
    return kept


def answer(c: Container, who: Principal, turns: list[Turn], complete: Complete) -> ChatReply:
    box = Toolbox(c, who, said=_words(turns))
    tools = box.schema()
    risk = c.cfg.risk
    scale = f"{risk.watch:g} watched, {risk.rate_limit:g} slowed down, {risk.block:g} blocked."
    messages: list[dict[str, Any]] = [{"role": "system", "content": SYSTEM + scale}]
    for n, t in enumerate(_latest(turns)):
        messages += t.messages(n)
    looked_up: list[str] = []
    for _ in range(MAX_ROUNDS):
        said = complete(messages, tools)
        calls = said.get("tool_calls") or []
        if not calls:
            return ChatReply(text=_clean(said.get("content")), proposals=[], looked_up=looked_up)
        messages.append(
            {"role": "assistant", "content": said.get("content") or "", "tool_calls": calls}
        )
        for call in calls:
            name, args = _parse(call)
            looked_up.append(name)
            result = box.call(name, args)
            messages.append(
                {"role": "tool", "tool_call_id": call.get("id", ""), "content": json.dumps(result)}
            )
        if box.proposals:
            # The page words these from the checked data. The model does not get to describe them.
            return ChatReply(text="", proposals=box.proposals, looked_up=looked_up)
    return ChatReply(
        text="I could not work that out. Say it in another way, or use the page itself.",
        proposals=[],
        looked_up=looked_up,
    )


def _parse(call: dict[str, Any]) -> tuple[str, Any]:
    f = call.get("function") or {}
    try:
        return str(f.get("name", "")), json.loads(f.get("arguments") or "{}")
    except (TypeError, ValueError):
        return str(f.get("name", "")), None


def _clean(text: Any) -> str:
    out = re.sub(r"<think>.*?(</think>|$)", "", str(text or ""), flags=re.DOTALL)
    return out.replace("**", "").strip() or "I have no answer to that."
