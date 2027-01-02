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
    # a rate limit does not block: the web firewall's own test passed, and the page says that
    assert _js("verificationFacts({traffic: 'blocked'}, 'rate_limit')") == [
        "the web firewall's own test passed"
    ]
    assert _js("verificationFacts({traffic: 'blocked'}, 'source_block')") == [
        "test traffic was blocked"
    ]
    assert _js("verificationFacts({states_killed: -1}, 'source_block')") == [
        "open connections could NOT be cut"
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


def test_who_decided_is_told_apart_everywhere():
    ai, person, agent = _js("['ai', 'operator', 'mcp'].map(decidedBy)")
    assert ai == "decided by the AI" and person == "set by an operator"
    assert "MCP" in agent and "operator" not in agent
    live, dev = ((STATIC / n).read_text(encoding="utf-8") for n in ("live.js", "devices.js"))
    for js in (live, dev):
        assert "decidedBy(p.intent.origin)" in js and '"set by an operator"' not in js
    state = live.split("function stageState")[1].split("\n}\n")[0]
    assert "decidedBy(top.p.intent.origin)" in state and '"Removed early"' in state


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


def _banner(*cases: str) -> list[list[str]]:
    app = (STATIC / "app.js").read_text(encoding="utf-8")
    fn = app[app.index("function computeStatus") :].split("\n}\n")[0] + "\n}"
    return _js(
        "(() => { const isProtected = (ip) => ip === '10.77.20.250'; "
        + fn
        + """
        const now = new Date().toISOString(), old = new Date(Date.now() - 36e5).toISOString();
        const H = {backends: [{backend: 'opnsense', reachable: true},
                              {backend: 'waf', reachable: true}]};
        const O = {active_policies: [], live_sources: [], mode: 'monitor'};
        const weak = Array.from({length: 23}, () => ({source_ip: '10.77.20.203', window_end: now}));
        const P = (kind, reason_codes, origin = 'ai') => ({created_at: now,
          intent: {kind, origin, reason_codes, target: {source_ip: '10.77.10.1'}}});
        const S = (at, ip = '10.77.10.1') => ({state: 'observing',
          sightings: [{source_ip: ip, last_seen: at}]});
        const calm = {state: 'observing', sightings: []};
        const userWatch = P('watch', ['robust_stats_anomaly', 'anomaly_only_observe']);
        return ["""
        + ", ".join(f"computeStatus({c})" for c in cases)
        + "].map((s) => [s.level, s.items.join('|')]); })()"
    )


def test_banner_stays_green_for_a_noisy_user_and_still_counts_the_windows():
    """Ordinary users gave up to 23 unusual windows in two minutes, more than some attackers."""
    ((level, items),) = _banner("O, H, weak, [userWatch], calm")
    assert level == "ok" and "23 unusual checks" in items


def test_banner_turns_amber_for_every_sign_that_users_do_not_give():
    scraper, scan, limited, hot, down = _banner(
        "O, H, weak, [userWatch], S(now)",  # seen by the session detector, risk only 25
        "O, H, [], [P('watch', ['suricata_alert', 'ids_only_observe'])], calm",
        "O, H, [], [P('rate_limit', [])], calm",
        "{...O, live_sources: [{risk: 50}]}, H, [], [], calm",
        "O, {backends: []}, [], [], calm",
    )
    assert scraper[0] == "warn" and "behaved unlike any user: 10.77.10.1" in scraper[1]
    assert scan[0] == "warn" and "watched after an alert" in scan[1]
    assert limited[0] == "warn" and "decided to restrict 1 address" in limited[1]
    assert hot[0] == "alert" and down[0] == "bad"


def test_banner_falls_back_to_every_unusual_window_without_a_session_detector():
    off, broken, unreadable = _banner(
        "O, H, weak, [], {state: 'off', sightings: []}",
        "O, H, weak, [], {state: 'failed: x', sightings: []}",
        "O, H, weak, [], null",
    )
    assert off[0] == broken[0] == unreadable[0] == "warn"


def test_old_sightings_and_our_own_probes_do_not_raise_the_banner():
    old, probe = _banner("O, H, [], [], S(old)", "O, H, [], [], S(now, '10.77.20.250')")
    assert old[0] == probe[0] == "ok"


def _gate(check: str, passed: str = "false", rest: str = "history: []") -> str:
    page = (
        "gateHtml({probation: null, REST, evaluations: [{evaluated_at: 't', n_learned: 1,"
        " candidate_model_id: 'm1', passed: PASSED, checks: [CHECK]}]})"
    )
    return _js(page.replace("REST", rest).replace("PASSED", passed).replace("CHECK", check))


def test_gate_tells_not_measured_from_measured_and_worse():
    none = _gate(
        "{name: 'attack_recall_regression', passed: false, value: null, detail: 'no runs'}"
    )
    few = _gate(
        "{name: 'sensitive_invariance', passed: false, value: 0,"
        " detail: 'on 3 bases: auth_fail_frac; fewer than 30 matched bases'}"
    )
    worse = _gate(
        "{name: 'sensitive_invariance', passed: false, value: -0.06, detail: 'x: auth_fail_frac'}"
    )
    for page in (none, few):
        assert "not enough data" in page and "</b> No:" not in page and "</b> No." not in page
    assert "failed logins" in worse and "less often" in worse


def test_a_promoted_model_is_not_said_to_wait():
    ok = "{name: 'ledger_clean', passed: true, value: 0, detail: ''}"
    done = "history: [{model_id: 'm1', status: 'passed', reason: ''}]"
    assert "waits for an administrator" in _gate(ok, "true")
    assert "waits for an administrator" not in _gate(ok, "true", done)
    tiles = _js(
        "decidesHtml({strategy: 'static'}, [], {status: null}, {probation: null,"
        " history: [{model_id: 'm1', status: 'passed'}], evaluations: [{passed: true,"
        " candidate_model_id: 'm1', checks: []}]})"
    )
    assert ">yes<" in tiles and "administrator decides" not in tiles and "no model:" in tiles


def test_traffic_change_panel_claims_only_what_was_compared():
    page = "adaptationHtml({monitor: %s, drift_reports: [%s]})"
    assert "No trusted profile" in _js(page % ("null", ""))
    assert "Nothing has been compared yet" in _js(page % ("{accepted_windows: 0}", ""))
    d = (
        "{signals: ['feature_shift'], assessment: 'concentrated', distinct_sources: 0,"
        " detected_at: 't', details: {shift_%s: 3, concentrated_new_routes: '/x'}}"
    )
    html = _js(page % ("{accepted_windows: 5}", d % "login_rate" + "," + d % "req_bytes_p95"))
    assert html.count("<tr>") == 3  # the head and two different findings
    assert "login rate" in html and "request size" in html
    assert "not known" in html and "a few addresses</td>" not in html
    assert "only a few addresses:" in html
