"""Static dashboard guards (ADR-015): offline, CSP-compatible, and no unescaped attacker strings."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from afw.policy.service import AFFECTING_STATES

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


def _remote_install() -> str:
    path = STATIC.parents[3] / "lab" / "host" / "remote-access" / "install.sh"
    return path.read_text(encoding="utf-8")


def test_every_lab_page_link_has_a_listener_on_the_same_port():
    """Links follow the address in the browser, so both ways in must use one set of ports."""
    js = _read("devices.js")
    pages = dict(re.findall(r"^  (\w+): \{ label: .*?port: (\d+)", js, re.MULTILINE))
    assert set(pages) == {"gns3", "fw01", "usr01", "desk01", "rental"}
    install = _remote_install()
    for name, port in pages.items():
        assert f"|{port}|" in install or f"RENTAL_PORT={port}" in install, name


def test_each_desktop_link_opens_its_own_machine():
    """DESK01's button used to open USR01's desktop: one port per machine, here and on the host."""
    js, install = _read("devices.js"), _remote_install()
    for node in ("USR01", "DESK01"):
        port = re.search(rf"{node.lower()}: \{{ label: \"{node} desktop\".*?port: (\d+)", js)
        assert port, node
        assert f'{node}: ["{node.lower()}"]' in js
        assert f'"{node.lower()}|{node}|{port[1]}"' in install


def _node(*files: str, run: str) -> object:
    """Run the page's own code in Node and return what ``run`` prints as JSON."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    code = "\n".join(files) + f"\nconsole.log(JSON.stringify({run}));"
    out = subprocess.run([node, "-"], input=code, capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def test_a_refresh_leaves_an_opened_section_open():
    """Every refresh replaced the HTML: a section closed while somebody was reading it."""
    app = _read("app.js")
    fn = app[app.index("const DRAWN") :].split("\n}\n")[0] + "\n}"
    draws, kept, other = _node(
        fn,
        run="""(() => {
          const el = {draws: 0, sections: [],
            set innerHTML(html) {
              this.draws += 1;
              this.sections = html.split(',').map((title) => {
                const d = {open: false};
                d.summary = {textContent: title, parentElement: d};
                return d;
              });
            },
            querySelectorAll(q) {
              return this.sections.filter((d) => !q.includes('[open]') || d.open)
                .map((d) => d.summary);
            }};
          setHtml(el, 'limits,speed');
          el.sections[0].open = true;
          setHtml(el, 'limits,speed');
          const draws = el.draws;
          setHtml(el, 'limits,speed,new');
          return [draws, el.sections[0].open, el.sections[1].open];
        })()""",
    )
    assert draws == 1, "unchanged content must not be drawn again"
    assert kept and not other


def test_requests_are_drawn_along_the_cables():
    """The way back from the WAF skipped its switch, so the dots flew beside the cable."""
    js = _read("live.js")
    there = re.search(r"const ids = \[(.+?)\];", js)
    back = re.search(r"if \(reached && !blocked\) ids\.push\((.+?)\);", js)
    assert there and back
    hops = re.findall(r'"([A-Z0-9-]+)"', f"{there[1]}, {back[1]}")
    assert hops == ["FW01", "SW-DMZ", "WAF01", "SW-DMZ", "FW01", "SW-APP", "APP01"]


def test_old_events_carry_their_date():
    """A time alone reads as today; yesterday's block once looked like tonight's."""
    js = _read("app.js")
    short = "const tShort = " + js.split("const tShort = ")[1].split("\n};")[0] + "\n};"
    got = _node(
        short,
        run="[new Date(), new Date(Date.now() - 864e5)].map((d) => "
        "[tShort(d.toISOString()), d.toLocaleDateString([], { day: 'numeric', month: 'short' })])",
    )
    (today, today_date), (yesterday, yesterday_date) = got  # type: ignore[misc]
    assert today_date not in today and yesterday.startswith(yesterday_date)


def test_device_panel_shows_every_state_that_still_touches_the_device():
    js = _read("devices.js")
    held = set(re.findall(r'"(\w+)"', js.split("const HELD = [")[1].split("]")[0]))
    assert held == {s.value for s in AFFECTING_STATES}


def test_a_long_block_stays_listed_after_120_newer_policies():
    js = _read("devices.js")
    fn = "function policiesTouching" + js.split("function policiesTouching")[1].split("\n}\n")[0]
    block = "{ policy_id: 'old', intent: { kind: 'source_block' } }"
    newer = "{ policy_id: 'new', intent: { kind: 'watch' } }"
    data = (
        f"const L = {{ d: {{ overview: {{ active_policies: [{block}] }}, policies: [{newer}] }} }};"
    )
    assert _node(data, fn + "\n}", run="policiesTouching('FW01').map((p) => p.policy_id)") == [
        "old"
    ]


def test_dropped_connection_count_uses_drops_only():
    # pf_other counts passes, outbound and IPv6 lines: it is not a number of blocks
    line = next(x for x in _read("app.js").splitlines() if '"Blocked at the firewall"' in x)
    assert "pf_block_client" in line and "pf_block_protected" in line and "pf_other" not in line
