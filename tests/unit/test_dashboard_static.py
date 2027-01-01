"""Static dashboard guards (ADR-015): offline, CSP-compatible, and no unescaped attacker strings."""

from __future__ import annotations

import re
from pathlib import Path

STATIC = Path(__file__).resolve().parents[2] / "src" / "afw" / "dashboard" / "static"


def _read(name: str) -> str:
    return (STATIC / name).read_text(encoding="utf-8")


def test_shell_loads_only_local_assets_and_no_inline_script():
    html = _read("index.html")
    # script-src 'self': no inline scripts, no handlers, nothing fetched from another origin
    assert re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html, re.IGNORECASE) is None
    assert re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE) is None
    assert not re.findall(r"""(?:src|href)=["']https?://""", html)
    for asset in re.findall(r'src="/static/([^"]+)"', html):
        assert (STATIC / asset).exists(), asset
    assert 'data-tab="live"' in html and "live.js" in html


def test_live_console_uses_only_documented_endpoints():
    js = _read("live.js")
    called = set(re.findall(r'api\(\s*[`"](/api/[a-z/_]+)', js))
    assert called <= {
        "/api/overview",
        "/api/policies",
        "/api/events",
        "/api/assessments",
        "/api/health",
        "/api/learning/shadow",
        "/api/learning/challenger",
        "/api/config",
        "/api/demo/status",
        "/api/demo/config",
        "/api/policies/simulate",
        "/api/policies/",  # last: /{id}/explain
    }, called
    # the console never starts anything itself: launching goes through app.js's confirm dialog
    assert "demoStart(" in js and "/api/demo/start" not in js


def test_demo_scenarios_offered_match_the_three_place_allow_list():
    """The dashboard labels only scenarios the host scripts and DemoConfig all accept."""
    from afw.config import DemoConfig

    allowed = set(DemoConfig().scenarios)
    for script in ("demo_control.sh", "demo_attack.sh"):
        text = (STATIC.parents[3] / "scripts" / script).read_text(encoding="utf-8")
        for s in allowed:
            assert s in text, (script, s)
            if script == "demo_attack.sh":  # a real branch, not just the allow-list
                assert re.search(rf"^  {s}\)", text, re.M), s
    labelled = set(re.findall(r'"((?:web|net)-[a-z-]+)": \{ group:', _read("app.js")))
    assert labelled == allowed, labelled ^ allowed


def test_vendored_files_match_vendor_md() -> None:
    """Every vendored file is pinned by sha256 in VENDOR.md, and ships its licence."""
    import hashlib

    vendor = STATIC / "vendor"
    notes = (vendor / "VENDOR.md").read_text(encoding="utf-8")
    files = [p for p in vendor.rglob("*") if p.is_file() and p.name != "VENDOR.md"]
    assert files
    for p in files:
        assert hashlib.sha256(p.read_bytes()).hexdigest() in notes, p
    assert (vendor / "uplot" / "LICENSE").read_text(encoding="utf-8").startswith("The MIT License")


def test_device_panel_uses_only_documented_endpoints_and_no_credentials():
    js = _read("devices.js")
    called = set(re.findall(r"api\(\s*[`\"](/api/[a-z/_]+)", js))
    assert called <= {
        "/api/health",
        "/api/geo/status",
        "/api/geo/preview/",
        "/api/access/targets",
        "/api/diag/commands",
        "/api/diag/run",
        "/api/access/waf",
        "/api/access/egress/",
        "/api/policies/simulate",
        "/api/policies",
        "/api/policies/",  # last: /{id}/revoke
    }, called
    # device UIs open in their own tab on the operator's tunnel; no password lives in the page
    assert not re.search(r"(?i)password\s*[:=]|token\s*[:=]\s*[\"']", js)
    assert 'rel="noopener noreferrer"' in js


def test_mode_control_only_uses_post_api_mode_and_never_forces_auto_silently():
    js = _read("mode.js")
    called = set(re.findall(r"api\(\s*[`\"](/api/[a-z/_]+)", js))
    assert called <= {"/api/mode", "/api/health", "/api/overview"}, called
    # switching to auto always asks first, and the page asks to go back to monitor after a run
    assert 'm === "auto"' in js and "confirmDialog" in js and "Switch back to monitor" in js
    # the page never changes the default: nothing here sets a mode on load
    assert "setMode(" not in js.split("function modeWatch")[0].split("async function setMode")[0]


def test_mode_prompt_only_follows_a_run_this_page_watched():
    js = _read("mode.js")
    assert "watchedRun" in js and "MS.watchedRun === d.run_id" in js


def test_demo_scripts_keep_the_attacker_usable_after_the_kill_switch():
    """The dashboard's Abort powers ATK01 off (ADR-046). The host scripts must boot it again and
    must start a run only on a running attacker, or the next demo attack silently does nothing."""
    import subprocess

    root = Path(__file__).resolve().parents[2] / "scripts"
    ctl = (root / "demo_control.sh").read_text()
    atk = (root / "demo_attack.sh").read_text()
    abort = ctl[ctl.index("  abort)") :]
    assert "afw lab start ATK01" in abort and 'pkill -f "scripts/demo_attack.sh"' in abort
    assert abort.index("afw scenario abort") < abort.index("afw lab start ATK01")  # kill first
    assert "ensure_atk01" in atk and atk.index("ensure_atk01") < atk.index(
        'put "{\\"state\\": \\"running\\"'
    )
    # a fresh attacker address per run, via a /32 route with a preferred source (no tool changes)
    assert "next_atk" in atk and "ip route replace 10.77.30.10/32" in atk and "src $atk" in atk
    for f in ("demo_control.sh", "demo_attack.sh"):
        subprocess.run(["bash", "-n", str(root / f)], check=True)


def test_evidence_bar_uses_configured_thresholds_and_escapes_controller_data():
    js = _read("live.js")
    body = js[js.index("function evidenceHtml") : js.index("const SECS")]
    for line in ("watch", "rate_limit", "block"):
        assert f"mark(rules.{line}," in body
    # every string that comes from the controller is escaped before it reaches the page
    for expr in ("esc(name(g))", "esc(fact(g))", "esc(label)", "esc(f(c.value))"):
        assert expr in body, expr
    # shown under the score in the case file, with or without a selected source
    assert js.count("${evidenceHtml(") == 2


def test_plain_words_do_not_overclaim():
    js = _read("live.js")
    # below the watch line a source is described as normal, never by its evidence categories
    narrate = js[js.index("function narrate") : js.index("function renderStory")]
    assert narrate.index("view.score < watch") < narrate.index("is ${why}. Risk")
    assert "looks normal" in narrate
    # "unaffected" only when every user request was served and no user address is restricted
    assert 'usersHeld ? "a user address is restricted" : okUsers === users.length ?' in js
    assert "${okUsers} of ${users.length}" in js
    # later lifecycle steps cannot be done while detection is pending
    for step in ("decide", "enforce", "verify", "expire"):
        assert re.search(rf"\b{step}: detected &&", js), step


def test_presenter_view_keeps_the_controls_the_demo_clicks():
    css = _read("app.css")
    hidden = [
        sel
        for sel, rule in re.findall(r"([^{}]+)\{([^{}]*)\}", css)
        if "display: none" in rule and "html.presenter" in sel
    ]
    for needed in ("[data-demo]", "[data-demo-abort]", "[data-mode]", "#modebar", ".dock {"):
        assert not any(needed in sel for sel in hidden), needed
