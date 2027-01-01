"""Failure paths of the operator scripts, run against stubbed commands.

Each script runs from a copy under ``tmp_path`` with ``HOME`` there too, and every command
that could reach the lab (ssh, scp, uv, curl, pkill) is a stub: nothing leaves the test.
"""

from __future__ import annotations

import fcntl
import gzip
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import tarfile
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


class Sandbox:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.bin = root / "bin"
        self.scripts = root / "repo" / "scripts"
        self.home = root / "home"
        self.log = root / "calls.log"
        for d in (self.bin, self.scripts, self.home / ".config" / "afw" / "demo"):
            d.mkdir(parents=True)
        for f in SCRIPTS.glob("*.sh"):
            shutil.copy(f, self.scripts / f.name)
        shutil.copy(SCRIPTS / "_demo_state.py", self.scripts)
        for name in ("ssh", "scp", "uv", "curl", "pkill", "sudo", "sleep", "gpg", "zstd"):
            self.stub(name, "exit 0")

    def stub(self, name: str, body: str) -> None:
        p = self.bin / name
        p.write_text(f'#!/bin/bash\necho "{name} $*" >>"{self.log}"\n{body}\n')
        p.chmod(0o755)

    def run(self, script: str, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(self.scripts / script), *args],
            capture_output=True,
            text=True,
            timeout=60,
            env={"HOME": str(self.home), "PATH": f"{self.bin}:{os.environ['PATH']}", **env},
        )

    def calls(self) -> str:
        return self.log.read_text() if self.log.exists() else ""

    @property
    def state_file(self) -> Path:
        return self.home / ".config" / "afw" / "demo" / "state.json"


@pytest.fixture
def box(tmp_path: Path) -> Sandbox:
    return Sandbox(tmp_path)


# ------------------------------------------------------------------ demo control
@pytest.mark.parametrize(
    ("uv_body", "state"),
    [
        ("echo \"run-1 aborted: ['ATK01 stopped']\"", "aborted"),
        ("echo \"run-1 aborted: ['ATK01 was not running']\"", "aborted"),
        ("echo \"run-1 aborted: ['project not found: ATK01 NOT stopped']\"", "error"),
        ("echo 'GNS3 unreachable' >&2; exit 1", "error"),
    ],
)
def test_abort_reports_aborted_only_when_atk01_is_confirmed_stopped(
    box: Sandbox, uv_body: str, state: str
) -> None:
    box.stub("uv", uv_body)
    box.state_file.write_text('{"state": "running", "run_id": "run-1"}')
    r = box.run("demo_control.sh", SSH_ORIGINAL_COMMAND="abort")
    assert json.loads(box.state_file.read_text())["state"] == state
    assert json.loads(r.stdout)["run_id"] == "run-1"
    assert r.returncode == (0 if state == "aborted" else 1)
    assert "pkill -f scripts/demo_attack.sh" in box.calls()


def test_concurrent_start_is_serialised_and_the_runner_does_not_hold_the_lock(
    box: Sandbox,
) -> None:
    ran = box.root / "runner"
    runner = box.scripts / "demo_attack.sh"
    # a long-running runner that records whether it inherited fd 9 (the lock)
    runner.write_text(
        f'#!/bin/bash\n{{ true >&9; }} 2>/dev/null && echo held >"{ran}" || echo free >"{ran}"\n'
    )
    runner.chmod(0o755)
    start = {"SSH_ORIGINAL_COMMAND": "start net-portscan"}
    box.stub("flock", 'exec /usr/bin/flock -w 1 "${@: -1}"')

    lock = box.state_file.parent / "start.lock"
    with lock.open("w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        r = box.run("demo_control.sh", **start)
        assert json.loads(r.stdout)["state"] == "error"
        assert not box.state_file.exists()

    assert json.loads(box.run("demo_control.sh", **start).stdout)["state"] == "starting"
    assert "already starting" in box.run("demo_control.sh", **start).stdout
    for _ in range(100):
        if ran.exists() and ran.read_text():
            break
        subprocess.run(["/bin/sleep", "0.05"], check=True)
    assert ran.read_text().strip() == "free"


# ------------------------------------------------------------------ demo attack
def test_watchdog_starts_only_after_the_run_has_begun(box: Sandbox) -> None:
    active = box.root / "active"
    box.stub("setsid", 'shift; exec "$@"')
    box.stub(
        "uv",
        f'case "$*" in\n'
        f'  *"scenario begin"*) touch "{active}"; echo "run-1 begun" ;;\n'
        f'  *watchdog*) [ -e "{active}" ] && echo watching || echo "no active run" ;;\n'
        f"esac",
    )
    r = box.run("demo_attack.sh", "net-portscan")
    assert r.returncode == 0, r.stderr
    log = box.state_file.parent / "watchdog.log"
    for _ in range(100):
        if log.exists() and log.read_text():
            break
        subprocess.run(["/bin/sleep", "0.05"], check=True)
    assert log.read_text().strip() == "watching"


# ------------------------------------------------------------- restore / backup
def _lab_stubs(box: Sandbox) -> Path:
    """ssh runs the remote command locally, with /var/lib/afw moved under tmp_path."""
    data = box.root / "var"
    data.mkdir()
    box.stub(
        "ssh",
        'c="${@: -1}"\n'
        f'c="${{c//\\/var\\/lib\\/afw/{data}}}"\n'
        'c="${c//\\/opt\\/afw\\/venv\\/bin\\/python/python3}"\n'
        'exec bash -c "$c"',
    )
    box.stub(
        "sudo",
        '[ "$1" = -u ] && shift 2\n[ "$1" = systemctl ] && exit 0\n'
        '[ "$1" = install ] && exec cp "${@: -2}"\nexec "$@"',
    )
    box.stub(
        "gpg",
        'while [ $# -gt 1 ]; do [ "$1" = -o ] && o=$2; shift; done\n'
        'if [ -n "${o:-}" ]; then cp "$1" "$o"; else cat "${DECRYPTED:-$1}"; fi',
    )
    box.stub(
        "zstd",
        'while [ $# -gt 1 ]; do [ "$1" = -o ] && o=$2; shift; done\n'
        'if [ -n "${o:-}" ]; then cat >"$o"; else cat; fi',
    )
    (box.home / ".config" / "afw" / "backup.passphrase").write_text("test")
    return data


def _archive(box: Sandbox, *, good: bool) -> Path:
    ctrl = box.root / "src" / "ctrl"
    ctrl.mkdir(parents=True)
    (ctrl / "afw.sqlite3").write_bytes(b"restored")
    with tarfile.open(ctrl / "state.tar", "w"):
        pass
    sums = "".join(
        f"{hashlib.sha256((ctrl / n).read_bytes()).hexdigest() if good else '0' * 64}  {n}\n"
        for n in ("afw.sqlite3", "state.tar")
    )
    (ctrl / "SHA256SUMS").write_text(sums)
    out = box.root / "arch.tar"
    with tarfile.open(out, "w") as t:
        t.add(ctrl, "ctrl")
    return out


def test_restore_stops_on_checksum_mismatch_before_touching_the_controller(box: Sandbox) -> None:
    _lab_stubs(box)
    r = box.run("restore_controller.sh", str(_archive(box, good=False)))
    assert r.returncode != 0
    assert "ssh " not in box.calls()


def test_restore_safety_copy_includes_the_wal(box: Sandbox) -> None:
    data = _lab_stubs(box)
    (data / "afw.sqlite3").write_bytes(b"current")
    (data / "afw.sqlite3-wal").write_bytes(b"uncheckpointed")
    # the later verification steps need a real controller; only the safety copy matters here
    box.run("restore_controller.sh", str(_archive(box, good=True)))
    (copy,) = data.glob("pre-restore-*.sqlite3")
    assert copy.read_bytes() == b"current"
    assert Path(f"{copy}-wal").read_bytes() == b"uncheckpointed"
    assert not (data / "afw.sqlite3-wal").exists()


def _db(path: Path) -> None:
    with sqlite3.connect(path) as c:
        c.execute("create table t (x)")
        c.execute("insert into t values (1)")
    c.close()


def test_backup_fails_when_the_snapshot_fails_and_never_reuses_an_old_one(box: Sandbox) -> None:
    data = _lab_stubs(box)
    (data / "afw.sqlite3").write_bytes(b"not a database" * 100)
    _db(data / ".backup-snapshot.sqlite3")  # left over from an interrupted run
    r = box.run("backup_controller.sh")
    assert r.returncode != 0
    assert "2/4" not in r.stdout
    assert not (data / ".backup-snapshot.sqlite3").exists()
    assert not list((box.home / "afw-backups" / "controller").glob("*.gpg"))


def test_backup_drill_stops_on_checksum_mismatch(box: Sandbox) -> None:
    data = _lab_stubs(box)
    _db(data / "afw.sqlite3")  # no models/ or challengers/ yet: tolerated
    r = box.run("backup_controller.sh", DECRYPTED=str(_archive(box, good=False)))
    assert "2/4" in r.stdout, r.stderr
    assert r.returncode != 0
    assert "CHECKSUM MISMATCH" in r.stdout
    assert "4/4" not in r.stdout


# ------------------------------------------------------------------ geoip
@pytest.mark.parametrize("install_rc", [0, 3])
def test_geoip_refresh_keeps_the_install_exit_code(box: Sandbox, install_rc: int) -> None:
    csv = box.root / "db.csv.gz"
    csv.write_bytes(gzip.compress(b"1.0.0.0,1.0.0.255,AU\n" * 100_001))
    box.stub("curl", f'while [ "$1" != -o ]; do shift; done; cp "{csv}" "$2"')
    box.stub("ssh", 'exec bash -c "${@: -1}"')
    box.stub("sudo", f'[ "$1" = -u ] && exit {install_rc}\nexit 0')
    box.stub("systemctl", "echo active")
    r = box.run("refresh_geoip.sh", "2026-12")
    assert r.returncode == install_rc, r.stderr
    assert ("installed" in r.stdout) == (install_rc == 0)
    assert "sudo rm -f /tmp/dbip.csv.gz" in box.calls()
