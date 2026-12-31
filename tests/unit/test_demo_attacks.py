"""The dashboard's attacks (ADR-046/054): safe payloads, honest ground truth, bounded polling."""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

import pytest
from conftest import ROOT
from typer.testing import CliRunner

from afw.cli import app
from afw.config import DemoConfig
from afw.lab.scenarios import load_registry

PAYLOADS = ROOT / "traffic" / "attack_payloads"


def test_every_demo_attack_is_registered_and_may_only_reach_the_waf(lab_cfg):
    reg = load_registry(ROOT / "config" / "scenarios.yaml", lab_cfg)
    for s in DemoConfig().scenarios:
        assert {str(t.ip) for t in reg.get(s).targets} == {"10.77.30.10"}, s


@pytest.mark.parametrize("name", ["xss.txt", "traversal.txt", "command.txt"])
def test_payloads_only_probe(name):
    """If the WAF ever failed, a payload must still be unable to change, fetch or send anything."""
    lines = (PAYLOADS / name).read_text().splitlines()
    assert 15 <= len(lines) <= 40 and len(set(lines)) == len(lines)
    harmful = re.compile(
        r"\b(rm|mv|dd|mkfs|shutdown|reboot|kill|chmod|chown|wget|curl|nc|ncat|bash|sh|python\w*|"
        r"perl|tee|crontab|useradd|fetch|XMLHttpRequest)\b|>\s*/|https?://|/dev/",
        re.I,
    )
    for line in lines:
        assert not harmful.search(line), line
        for n in re.findall(r"sleep (\d+)", line):
            assert int(n) <= 1, line


def test_attack_tools_only_ever_name_the_waf():
    """Every address in the runner is the WAF, the client zones it configures, or the gateway."""
    text = (ROOT / "scripts" / "demo_attack.sh").read_text()
    urls = re.findall(r"(?:https?|ssh)://([^/\"'\s:]+)", text)
    assert urls and set(urls) == {"10.77.30.10"}


def test_web_attack_tools_do_not_announce_themselves():
    """The WAF blocks ffuf and sqlmap by name (rule 913100). A demo that relied on that would show
    a tool being recognised, not an attack being detected."""
    text = (ROOT / "scripts" / "demo_attack.sh").read_text().replace("\\\n", " ")
    calls = [x for x in text.splitlines() if re.search(r"timeout \d+ (ffuf|sqlmap) ", x)]
    assert len(calls) == 4
    for call in calls:
        assert "$BROWSER" in call or "--random-agent" in call, call


def run_manifest(tmp_path: Path, monkeypatch, attacker: str):
    monkeypatch.chdir(ROOT)
    runs = tmp_path / ".config" / "afw" / "runs"
    runs.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(tmp_path))
    record = {
        "run_id": "run-1",
        "scenario_id": "web-distributed-guessing",
        "operator": "demo-trigger",
        "status": "ended",
        "begun_at": "2026-12-31T12:00:00Z",
        "ended_at": "2026-12-31T12:01:00Z",
    }
    (runs / "run-1.json").write_text(json.dumps(record))
    out = tmp_path / "m.json"
    args = ["scenario", "manifest", "run-1", str(out), "--attacker", attacker]
    return CliRunner().invoke(app, args), out


def test_every_address_of_a_distributed_attack_is_labelled(tmp_path, monkeypatch):
    res, out = run_manifest(tmp_path, monkeypatch, "10.77.10.200,10.77.10.201")
    assert res.exit_code == 0, res.output
    attack = [s["ip"] for s in json.loads(out.read_text())["sources"] if s["role"] == "attack"]
    assert attack == ["10.77.10.200", "10.77.10.201"]


def test_a_user_address_cannot_be_labelled_as_the_attacker(tmp_path, monkeypatch):
    res, out = run_manifest(tmp_path, monkeypatch, "10.77.10.200,10.77.20.10")
    assert res.exit_code != 0 and not out.exists()


def test_scheduled_backup_prunes_only_its_own_folder(tmp_path):
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    script = (ROOT / "scripts" / "scheduled.sh").read_text()
    (repo / "scripts" / "scheduled.sh").write_text(script)
    stub = '#!/bin/bash\ntouch "$AFW_BACKUP_DIR/afw-controller-20261231T000000Z.tar.zst.gpg"\n'
    (repo / "scripts" / "backup_controller.sh").write_text(stub)
    (repo / "scripts" / "backup_controller.sh").chmod(0o755)
    mine, manual = tmp_path / "afw-backups" / "scheduled", tmp_path / "afw-backups" / "controller"
    for d in (mine, manual):
        d.mkdir(parents=True)
        for day in range(1, 21):
            (d / f"afw-controller-202612{day:02}T000000Z.tar.zst.gpg").touch()
    env = {**os.environ, "HOME": str(tmp_path)}
    cmd = ["bash", str(repo / "scripts" / "scheduled.sh"), "backup"]
    subprocess.run(cmd, env=env, check=True, capture_output=True)
    left = sorted(p.name for p in mine.iterdir())
    assert len(left) == 14 and left[-1].startswith("afw-controller-20261231")
    assert left[0].startswith("afw-controller-20261208")
    assert len(list(manual.iterdir())) == 20
