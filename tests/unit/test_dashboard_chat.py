"""The chat panel: nothing is sent to the firewall before a person confirms it."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

STATIC = Path(__file__).resolve().parents[2] / "src/afw/dashboard/static"

# The page around the chat: elements that remember what was put in them, and an API that answers
# from a list and remembers what it was asked.
PAGE = """
const nodes = {}, asked = [], replies = [];
const $ = (q) => nodes[q] ??= {value: "", textContent: "", innerHTML: "", hidden: true, attrs: {},
  classList: {toggle() {}}, setAttribute(k, v) { this.attrs[k] = v; }, addEventListener() {},
  focus() {}};
const document = {documentElement: {classList: {toggle() {}}}};
const esc = (v) => String(v ?? "").replaceAll("&", "&amp;").replaceAll("<", "&lt;")
  .replaceAll(">", "&gt;").replaceAll('"', "&quot;");
const fmt = String, demoName = (id) => id, refresh = () => {}, slow = () => {};
const cleanError = (e) => e.message;
const api = async (path, o = {}) => {
  asked.push([path, o.method ?? "GET", o.body ? JSON.parse(o.body) : null]);
  const r = path === "/api/assistant" && !o.method ? {configured: true, ready: true}
    : replies.shift();
  if (r instanceof Error) throw r;
  return r;
};
const done = (state, kind = "source_block") =>
  ({state, intent: {kind}, verification: {readback: true}, validation_notes: ["no room left"]});
const body = (ip) => ({kind: "source_block", target: {type: "source", source_ip: ip},
  duration_s: 300});
const card = (o = {}) => ({kind: "policy", needs: "operator", allowed: true, valid: true,
  problems: [], notes: [], body: body("10.77.10.40"), policy: null, value: null,
  call: {name: "restrict_address", args: {minutes: 5}}, ...o});
const cards = (...ps) => ({text: "", proposals: ps, looked_up: []});
const says = (text) => ({text, proposals: [], looked_up: []});
const posted = () => asked.filter((a) => a[1] === "POST" && a[0] !== "/api/assistant");
"""


def _run(body: str) -> Any:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    words = (STATIC / "words.js").read_text(encoding="utf-8")
    chat = (STATIC / "chat.js").read_text(encoding="utf-8")
    code = f"{PAGE}\n{words}\n{chat}\n(async () => {{ await chatCheck(); {body} }})()"
    code += ".then((r) => console.log(JSON.stringify(r)));"
    out = subprocess.run([node, "-"], input=code, capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def test_a_request_shows_a_card_and_sends_nothing():
    r = _run(
        "replies.push(cards(card())); await chatSay('block 10.77.10.40');"
        " return {posted: posted(), log: $('#chat-log').innerHTML};"
    )
    assert r["posted"] == []
    assert "Block from network: 10.77.10.40" in r["log"] and "For 5 minutes" in r["log"]
    assert "data-chat-yes" in r["log"]


@pytest.mark.parametrize("yes", ["yes", "Yes!", "ok", "do it", "نعم"])
def test_yes_sends_exactly_the_checked_action_once(yes: str):
    r = _run(
        "replies.push(cards(card()), done('enforced')); await chatSay('block it');"
        f" await chatSay({json.dumps(yes)}); await chatDo(1);"
        " return {posted: posted(), asked: asked.length, log: $('#chat-log').innerHTML};"
    )
    ((path, _, body),) = r["posted"]
    assert path == "/api/policies" and body["target"]["source_ip"] == "10.77.10.40"
    assert r["asked"] == 3  # ready?, the question, the action: the AI was not asked about "yes"
    assert "In force." in r["log"] and "the rule is on the device" in r["log"]


def test_one_yes_never_confirms_several_cards():
    """Asked to decline a proposal, the model once prepared two wrong cards (final.json)."""
    r = _run(
        "replies.push(cards(card(), card({body: body('10.77.10.41')})), done('enforced'));"
        " await chatSay('go'); await chatSay('yes'); const before = posted().length;"
        " await chatDo(2); return {before, posted: posted(), log: $('#chat-log').innerHTML};"
    )
    assert r["before"] == 0 and "2 cards are waiting" in r["log"]
    assert [p[2]["target"]["source_ip"] for p in r["posted"]] == ["10.77.10.41"]


@pytest.mark.parametrize("other", ["no", "cancel", "yes but make it longer", "what is this?"])
def test_anything_but_a_plain_yes_does_nothing(other: str):
    r = _run(
        "replies.push(cards(card()), says('hm')); await chatSay('block it');"
        f" await chatSay({json.dumps(other)}); await chatSay('yes');"
        " return {posted: posted(), log: $('#chat-log').innerHTML};"
    )
    assert r["posted"] == [] and "Nothing was changed" in r["log"]


def test_refused_and_forbidden_cards_cannot_be_confirmed():
    r = _run(
        "replies.push(cards(card({valid: false, problems: ['10.77.50.10 is protected']}),"
        " card({allowed: false, needs: 'admin'})), says('hm'));"
        " await chatSay('block it'); const log = $('#chat-log').innerHTML;"
        " await chatDo(1); await chatDo(2); await chatSay('yes'); return {posted: posted(), log};"
    )
    assert r["posted"] == [] and "data-chat-yes" not in r["log"]
    assert "10.77.50.10 is protected" in r["log"] and "needs an administrator token" in r["log"]


@pytest.mark.parametrize(
    ("result", "says", "tone"),
    [
        ("done('rejected')", "Refused by the safety check.", "bad"),
        ("new Error('another restriction is being applied')", "Not done. Another", "bad"),
        ("done('applied_unverified')", "still confirming it", "done"),
        ("done('rollback_pending')", "Nothing was changed. The same restriction", "bad"),
    ],
)
def test_a_result_is_reported_as_it_is(result: str, says: str, tone: str):
    r = _run(
        f"replies.push(cards(card()), {result}); await chatSay('block'); await chatSay('yes');"
        " return $('#chat-log').innerHTML;"
    )
    assert says in r and f'chat-result {tone}"' in r and "chat-result good" not in r


def test_a_late_confirmation_reaches_the_card():
    r = _run(
        "const late = (s) => ({...done(s, 'geo_block'), policy_id: 'pol-7'});"
        " globalThis.setTimeout = (f) => { f(); };"
        " replies.push(cards(card()), late('applied_unverified'), late('applied_unverified'),"
        " new Error('503'), late('enforced')); await chatSay('block'); await chatSay('yes');"
        " const first = $('#chat-log').innerHTML;"
        " for (let i = 0; i < 20; i += 1) await null;"
        " return {first, then: $('#chat-log').innerHTML, last: asked.at(-1)[0]};"
    )
    assert "still confirming it" in r["first"] and "chat-result good" not in r["first"]
    assert "In force." in r["then"] and r["last"] == "/api/policies/pol-7"


def test_a_two_way_country_block_says_what_could_be_checked():
    """The real answer of 2027-01-02. Incoming traffic cannot be tested, so the state never says
    enforced."""
    r = _run(
        "return chatOutcome(card(), {state: 'applied_unverified',"
        " expires_at: '2027-01-02T08:41:35Z', intent: {kind: 'geo_block'},"
        " verification: {readback: true,"
        " traffic_inbound: 'n/a: no real-country inbound traffic reaches the lab',"
        " traffic_outbound: 'blocked: alidns-cn; control cloudflare-dns connected',"
        " traffic: 'read-back only'}});"
    )
    assert r[0] == "good" and "the rule is on the device" in r[1]
    assert "incoming traffic not tested" in r[1] and "alidns-cn was blocked while" in r[1]


def test_the_safety_checks_notes_are_in_plain_words():
    r = _run(
        "return ['REAL geography: 7876 networks of CN (DB-IP 2027-01)',"
        " 'inbound: verified by table read-back only (no real-country traffic reaches the lab)',"
        " 'something new'].map(noteWord);"
    )
    assert r[0] == "7,876 networks belong to it, by the list DB-IP 2027-01."
    assert r[1].startswith("Incoming: no traffic from there") and r[2] == "Something new"


@pytest.mark.parametrize(
    ("proposal", "path"),
    [
        ("{kind: 'mode', value: 'auto', body: {mode: 'auto'}}", "/api/mode"),
        ("{kind: 'attack', value: 'web-sqli-probe', body: {}}", "/api/demo/start/web-sqli-probe"),
        ("{kind: 'stop_attack', body: {}}", "/api/demo/abort"),
        (
            "{kind: 'revoke', body: {}, policy: {policy_id: 'pol-1', intent: body('10.0.0.1')}}",
            "/api/policies/pol-1/revoke",
        ),
    ],
)
def test_every_card_uses_the_normal_route(proposal: str, path: str):
    r = _run(
        f"replies.push(cards(card({proposal})), {{...done('rolled_back'), mode: 'auto'}});"
        " await chatSay('go'); const log = $('#chat-log').innerHTML; await chatSay('yes');"
        " return {path: posted()[0][0], log};"
    )
    assert r["path"] == path
    assert path != "/api/mode" or "It can be wrong about real people" in r["log"]


def test_what_the_model_says_is_shown_as_text():
    r = _run(
        "replies.push(says('<img src=x onerror=alert(1)>')); await chatSay('<b>hi</b>');"
        " return $('#chat-log').innerHTML;"
    )
    assert "<img" not in r and "<b>" not in r and "&lt;img" in r


def test_the_ai_is_told_what_became_of_a_card_but_not_of_errors():
    r = _run(
        "replies.push(cards(card()), done('enforced'), new Error('503'), says('ok'));"
        " await chatSay('block 10.77.10.40'); await chatSay('yes'); await chatSay('hello');"
        " await chatSay('unblock it'); return asked.at(-1)[2].messages;"
    )
    assert [m["content"] for m in r if m["role"] == "user"] == [
        "block 10.77.10.40",
        "hello",
        "unblock it",
    ]
    (card,) = [m["card"] for m in r if m["role"] == "assistant"]
    assert card == {"name": "restrict_address", "args": {"minutes": 5}, "outcome": "done"}


def test_a_long_conversation_stays_within_what_the_controller_accepts():
    r = _run(
        "for (let i = 0; i < 20; i += 1) { replies.push(says('y'.repeat(3000)));"
        " await chatSay('x'.repeat(1000)); } return asked.at(-1)[2].messages;"
    )
    assert len(r) <= 12 and r[0]["role"] == "user" and r[-1]["role"] == "user"
    assert max(len(m["content"]) for m in r) <= 1000


def test_several_cards_from_one_action_are_told_once():
    r = _run(
        "replies.push(cards(card(), card()), says('ok')); await chatSay('unblock all');"
        " await chatSay('hm'); return asked.at(-1)[2].messages;"
    )
    assert [m["role"] for m in r] == ["user", "assistant", "user"]
    assert r[1]["card"]["outcome"] == "not_confirmed"


def test_it_says_when_the_assistant_is_away():
    r = _run(
        "CHAT.state = 'down'; renderChat(); await chatSay('block');"
        " return {log: $('#chat-log').innerHTML, off: $('#chat-text').disabled, n: asked.length};"
    )
    assert "Everything else on this page still works" in r["log"] and r["off"] and r["n"] == 1


def test_the_panel_is_reachable_and_hidden_when_signed_out():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    assert re.search(r'<aside id="chat" class="chat in-only"[^>]*hidden', html)
    assert 'aria-controls="chat"' in html and '<label class="sr-only" for="chat-text">' in html
    gate = css.index('html:not([data-gate=""]) :is(.in-only')
    assert "display: none" in css[gate : gate + 80]
    # the chat may call only these itself; the rest goes through chatPath
    js = (STATIC / "chat.js").read_text(encoding="utf-8")
    assert set(re.findall(r'api\(\s*["`](/api/[a-z/]+)', js)) == {
        "/api/assistant",
        "/api/policies/",
    }


def test_a_block_that_is_already_in_force_is_not_reported_as_done():
    r = _run(
        "const old = {state: 'enforced', expires_at: '2027-01-02T08:41:35Z',"
        " intent: {kind: 'source_block', duration_s: 300}, verification: {readback: true}};"
        "const asked20 = card({body: {...body('10.77.10.40'), duration_s: 1200}});"
        "replies.push(cards({...asked20, valid: false, policy: old, problems: ['end it first']}));"
        "await chatSay('make it 20 minutes');"
        "return {log: $('#chat-log').innerHTML, late: chatOutcome(asked20, old)};"
    )
    assert "already in force until" in r["log"] and "nd it first" in r["log"]
    assert "data-chat-yes" not in r["log"] and "safety check" not in r["log"]
    # the same when it came into force between the card and the click
    assert r["late"][0] == "bad" and "Nothing was changed" in r["late"][1]


def test_cards_say_how_much_and_how_long():
    r = _run(
        "const i = {kind: 'rate_limit', rate_profile: 'strict', duration_s: 3600,"
        " target: {type: 'source', source_ip: '10.77.10.51'}};"
        "return [chatAction(card({kind: 'approve', policy: {policy_id: 'p', intent: i}})).detail,"
        " chatAction(card({body: {...i}})).title];"
    )
    assert r == ["Slow down a lot: 10.77.10.51, for 1 hour", "Slow down a lot: 10.77.10.51"]


@pytest.mark.parametrize("kind", ["attack", "stop_attack"])
def test_an_attack_that_did_not_start_or_stop_is_not_called_a_success(kind: str):
    r = _run(
        f"return chatOutcome(card({{kind: '{kind}'}}), {{state: 'error', error: 'ssh timed out'}});"
    )
    assert r == ["bad", "Not done. Ssh timed out."]


def test_nothing_is_asked_while_an_action_is_being_carried_out():
    r = _run(
        "let finish; replies.push(cards(card())); await chatSay('block it');"
        "replies.push(new Promise((ok) => { finish = ok; }));"
        "const doing = chatSay('yes'); await 0; const before = asked.length;"
        "$('#chat-text').value = 'and another'; chatSend(); await 0;"
        "const during = {sent: asked.length - before, kept: $('#chat-text').value,"
        " off: $('#chat-send').disabled};"
        "finish(done('enforced')); await doing;"
        "return {...during, after: $('#chat-send').disabled};"
    )
    assert r == {"sent": 0, "kept": "and another", "off": True, "after": False}


def test_what_was_left_out_is_shown():
    r = _run(
        "replies.push({...cards(card()), missed: ['nothing matches PE']});"
        "await chatSay('block it and unblock Peru'); return $('#chat-log').innerHTML;"
    )
    assert "Part of this was not prepared: nothing matches PE." in r and "data-chat-yes" in r
