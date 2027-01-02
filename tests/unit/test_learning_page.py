"""The AI learning tab: its measured figures are the evidence, and its words match the record."""

from __future__ import annotations

import json
import re
import runpy
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from afw.domain.policy import PolicyKind, PolicyState
from afw.features.network import FEATURE_NAMES, QUANTITIES

ROOT = Path(__file__).resolve().parents[2]
STATIC = ROOT / "src/afw/dashboard/static"
HELPERS = """
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const fmt = (x, d = 2) => (x === null || x === undefined ? "-" : Number(x).toFixed(d));
const tShort = (x) => String(x), badge = (_, t) => esc(t), checks = () => "";
"""


def _js(run: str) -> Any:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    parts = [(STATIC / n).read_text(encoding="utf-8") for n in ("words.js", "learning.js")]
    code = "\n".join([parts[0], HELPERS, parts[1], f"console.log(JSON.stringify({run}));"])
    out = subprocess.run([node, "-"], input=code, capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def test_measured_results_are_exactly_the_committed_evidence():
    build = runpy.run_path(str(ROOT / "scripts/build_dashboard_results.py"))["build"]
    shown = json.loads((STATIC / "results.json").read_text(encoding="utf-8"))
    assert shown == build()
    assert (ROOT / shown["evidence"]).is_file()


def test_every_policy_kind_and_state_has_a_plain_name():
    words = _js("[Object.keys(KIND_WORDS), Object.keys(STATE_WORDS)]")
    assert set(words[0]) == {k.value for k in PolicyKind}
    assert set(words[1]) == {s.value for s in PolicyState}


def test_a_failed_verification_is_never_worded_as_a_success():
    bad = _js(
        "verificationFacts({readback: false, traffic: 'NOT blocked', legitimate_ok: false},"
        " 'source_block')"
    )
    assert len(bad) == 3 and all("NOT" in x for x in bad)
    # a rate limit does not block: its WAF self-test passed, and that is what the page says
    assert _js("verificationFacts({traffic: 'blocked'}, 'rate_limit')") == ["WAF self-test passed"]
    assert _js("verificationFacts({traffic: 'blocked'}, 'source_block')") == [
        "test traffic was blocked"
    ]
    assert _js("verificationFacts({something_new: 3}, 'watch')") == ["something new: 3"]


def test_gate_page_says_refused_and_escapes_what_the_controller_sends():
    check = "{name: 'ledger_clean', passed: %s, value: 0, limit: 0, detail: '<img src=x>'}"
    page = (
        "gateHtml({probation: null, history: [], evaluations:"
        " [{evaluated_at: 't', n_learned: 1, passed: %s, checks: [%s]}]})"
    )
    refused = _js(page % ("false", check % "false"))
    assert "Refused. The current model stays." in refused and "Fail" in refused
    passed = _js(page % ("true", check % "true"))
    assert "waits for an administrator" in passed and "Refused" not in passed
    hostile = _js(
        "gateHtml({probation: null, history: [{model_id: '<script>', status: 'x', reason: '<b>'}],"
        " evaluations: [{evaluated_at: 't', n_learned: '<i>', passed: false,"
        " checks: [{name: '<u>', passed: false, detail: ''}]}]})"
    )
    for tag in ("<script>", "<b><", "<u>"):
        assert tag not in hostile, tag


def test_repeated_drift_findings_are_counted_not_repeated():
    d = (
        "{signals: ['new_endpoint'], assessment: 'concentrated',"
        " details: {new_endpoints: '/a'}, distinct_sources: %d, detected_at: '%s'}"
    )
    got = _js(f"groupDrift([{d % (3, 'new')}, {d % (7, 'old')}])")
    assert len(got) == 1
    assert (got[0]["n"], got[0]["sources"], got[0]["last"], got[0]["first"]) == (2, 7, "new", "old")


def test_made_up_data_is_never_listed_as_an_experiment():
    js = (STATIC / "learning.js").read_text(encoding="utf-8")
    body = js.split("async function renderExperiments")[1].split("\n}\n")[0]
    assert "!/synthetic/i.test(" in body and "ex.slice" not in body


def test_an_operators_decision_is_not_credited_to_the_ai():
    js = (STATIC / "live.js").read_text(encoding="utf-8")
    body = js.split("function stageState")[1].split("\n}\n")[0]
    assert 'origin !== "ai") words.decide' in body
    assert '"Removed early"' in body


def test_scripts_do_not_declare_the_same_name_twice():
    """Classic scripts share one scope: a second ``const`` of a name stops the whole file."""
    names = [
        n
        for f in STATIC.glob("*.js")
        for n in re.findall(
            r"^(?:const|let|function|async function) +([\w$]+)", f.read_text(encoding="utf-8"), re.M
        )
    ]
    assert not {n for n in names if names.count(n) > 1}


def test_network_reasons_are_readable_for_every_measured_quantity():
    assert set(_js("Object.keys(NET_WORDS)")) == set(QUANTITIES)
    for name in FEATURE_NAMES:
        text = _js(f"networkReason('{name}=86.5508 (unfamiliar at 2.57985)')")
        assert text.endswith(f"86.6, unfamiliar from 2.6 ({int(name.rsplit('_', 1)[1]) // 60} min)")
        assert "=" not in text and "_" not in text
    assert _js("networkReason('something else')") == "something else"


def test_banner_is_amber_when_the_ai_acted_and_not_for_single_weak_signals():
    """Ordinary users raise weak signals every hour: an always-amber banner is not read."""
    app = (STATIC / "app.js").read_text(encoding="utf-8")
    fn = app[app.index("function computeStatus") :].split("\n}\n")[0] + "\n}"
    setup = (
        "(() => { const isProtected = () => false; " + fn + " const now = new Date().toISOString();"
        " const health = {backends: [{backend: 'opnsense', reachable: true},"
        " {backend: 'waf', reachable: true}]};"
        " const over = {active_policies: [], live_sources: [], mode: 'monitor'};"
        " const weak = [{source_ip: '10.77.20.1', window_end: now}];"
        " const policy = (kind, origin) => ({created_at: now,"
        " intent: {kind, origin, target: {source_ip: '10.77.10.1'}}});"
        " return [computeStatus(over, health, weak, [policy('watch', 'ai')]),"
        " computeStatus(over, health, weak, [policy('rate_limit', 'ai')]),"
        " computeStatus({...over, live_sources: [{risk: 50}]}, health, [], []),"
        " computeStatus(over, {backends: []}, [], [])]"
        ".map((s) => [s.level, s.items.join('|')]); })()"
    )
    weak, acted, attack, down = _js(setup)
    assert weak[0] == "ok" and "1 unusual window" in weak[1]  # still shown, just not an alarm
    assert acted[0] == "warn" and "decided to restrict 1 source" in acted[1]
    assert attack[0] == "alert" and down[0] == "bad"
