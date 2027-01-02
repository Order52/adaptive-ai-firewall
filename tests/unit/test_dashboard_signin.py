"""Signing in: one clear panel, one sentence per problem, and no token kept before it works."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
STATIC = ROOT / "src/afw/dashboard/static"

# The smallest page the sign-in code needs: elements that remember what was set on them.
PAGE = """
const nodes = {}, stored = {}, asked = [];
let reloads = 0;
const $ = (q) => nodes[q] ??= {value: "", textContent: "", hidden: false, attrs: {},
  setAttribute(k, v) { this.attrs[k] = v; }, addEventListener() {}, focus() {}, select() {},
  contains: () => false};
const document = {documentElement: {dataset: {}}, addEventListener() {}, title: ""};
const location = {reload() { reloads += 1; }};
const localStorage = {setItem(k, v) { stored[k] = v; }, removeItem(k) { delete stored[k]; }};
let TOKEN = "", ROLE = "viewer", overview = null, answer = null;
const loadRole = async () => {}, refresh = () => {}, slow = () => {};
const fetch = async (path, o) => {
  asked.push([path, o.headers.Authorization]);
  if (answer === null) throw new TypeError("Failed to fetch");
  return {status: answer[0], ok: answer[0] < 400, headers: {get: () => answer[1] ?? null},
    text: async () => "{}", json: async () => ({})};
};
const event = {preventDefault() {}};
"""


def _run(body: str, token: str = "") -> Any:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    app = (STATIC / "app.js").read_text(encoding="utf-8")
    words = (STATIC / "words.js").read_text(encoding="utf-8")
    sign_in = app[app.index("function setGate") : app.index("// One row per key")]
    page = PAGE.replace('let TOKEN = ""', f"let TOKEN = {json.dumps(token)}")
    code = f"{page}\n{words}\n{sign_in}\n(async () => {{ {body} }})()"
    code += ".then((r) => console.log(JSON.stringify(r)));"
    out = subprocess.run([node, "-"], input=code, capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def _sign_in(answer: str, typed: str = "abc") -> Any:
    return _run(
        f"answer = {answer}; $('#token-input').value = {json.dumps(typed)}; await signIn(event);"
        " return {error: $('#token-error').textContent, stored, reloads, asked,"
        " marked: ($('#token-input').attrs['aria-invalid'] ?? 'false')};"
    )


@pytest.mark.parametrize(
    ("answer", "says"),
    [
        ("[401]", "not accepted"),
        ("[429, '41']", "Try again in 41 seconds"),
        ("[503]", "answered with an error (503)"),
        ("null", "does not answer"),
    ],
)
def test_a_token_that_did_not_work_is_explained_and_never_kept(answer: str, says: str):
    got = _sign_in(answer)
    assert says in got["error"] and got["marked"] == "true"
    assert got["stored"] == {} and got["reloads"] == 0


def test_an_accepted_token_is_kept_and_opens_the_page():
    got = _sign_in("[200]", " abc \n")  # copied from a terminal, with spaces around it
    assert got["stored"] == {"afw_token": "abc"} and got["reloads"] == 1 and not got["error"]
    assert got["asked"] == [["/api/whoami", "Bearer abc"]]


def test_an_empty_form_asks_nobody():
    got = _sign_in("[200]", "  ")
    assert got["error"] == "Paste your token first." and got["asked"] == []


@pytest.mark.parametrize("typed", ["abc\u200b", "a bc", "ключ"])
def test_a_hidden_character_is_named_as_the_problem(typed: str):
    """The browser refuses to send it, which used to read as "the controller does not answer"."""
    got = _sign_in("[200]", typed)
    assert "special character" in got["error"] and got["asked"] == [] and got["stored"] == {}


def test_nothing_is_requested_while_signed_out():
    """Polling without a token would trip the lockout and then refuse the right token too."""
    got = _run(
        "answer = [200]; let e = '';"
        " try { await api('/api/overview'); } catch (x) { e = x.message; }"
        " return [e, asked];"
    )
    assert got[0].startswith("401") and got[1] == []


def test_a_token_that_stops_working_brings_back_the_sign_in_panel():
    got = _run(
        "answer = [401]; for (let i = 0; i < 3; i++) await api('/api/overview').catch(() => {});"
        " return [document.documentElement.dataset.gate, $('#token-error').textContent,"
        " asked.length];",
        token="old",
    )
    assert got[0] == "signin" and "no longer accepted" in got[1]
    assert got[2] == 1, "one refusal is enough to stop asking"


def test_signing_out_forgets_the_token():
    assert _run("stored.afw_token = 'x'; signOut(); return [stored, reloads];") == [{}, 1]


def test_only_the_panel_shows_until_somebody_is_signed_in():
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert '<html lang="en" data-gate="connecting"' in html
    assert re.search(
        r'html:not\(\[data-gate=""\]\) :is\(\.in-only, \.nav, main\) \{ display: none', css
    )


class _Text(HTMLParser):
    """What somebody reads in the page itself."""

    def __init__(self) -> None:
        super().__init__()
        self.words: list[str] = []

    def handle_data(self, data: str) -> None:
        self.words.append(data)


def test_the_page_speaks_plainly():
    """Words only the people who built it know stay out of titles and explanations."""
    page = _Text()
    page.feed((STATIC / "index.html").read_text(encoding="utf-8"))
    text = " ".join(page.words)
    jargon = r"\b(HST|FPR|champion|challenger|probation|telemetry|enforce\w*|revoke\w*|baseline)\b"
    found = re.findall(jargon, text, flags=re.IGNORECASE)
    assert not found, found


def test_false_alarms_on_new_users_are_the_measured_ones():
    """The figure stored with a model is low by design: its limit was set on that same traffic."""
    words = (STATIC / "words.js").read_text(encoding="utf-8")
    shown = dict(re.findall(r'"(\w+ 2)": (0\.\d+)', words))
    evidence = ROOT / "artifacts/evidence/p7-2026-10-28/select/select.json"
    measured = json.loads(evidence.read_text(encoding="utf-8"))["benign"]["R2/p7-sel"]
    assert shown == {
        f"{name} 2": str(measured["detectors"][name]["rate"])
        for name in ("robust_stats", "isolation_forest")
    }
