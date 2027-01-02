"""The chat's language model on the lab host: reachable through one socket, and with no network."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
HERE = ROOT / "lab/host/assistant"


@pytest.fixture
def units(tmp_path: Path) -> dict[str, str]:
    subprocess.run(
        ["bash", str(HERE / "install.sh")],
        check=True,
        env={**os.environ, "AFW_UNITS_ONLY": str(tmp_path)},
    )
    return {p.name: p.read_text(encoding="utf-8") for p in tmp_path.iterdir()}


def test_the_model_has_no_network_at_all(units: dict[str, str]):
    """Loopback alone would leave it this machine's name server, and with it a way out."""
    unit = units["afw-assistant.service"]
    assert "--host /run/afw-assistant/model.sock " in unit and "--port" not in unit
    assert "PrivateNetwork=yes" in unit.splitlines()
    assert "RestrictAddressFamilies=AF_UNIX AF_NETLINK" in unit.splitlines()
    assert "--api-key-file %d/api.key" in unit and "--offline" in unit
    assert "--cache-ram 1024" in unit and "MemoryMax=4G" in unit  # the lab needs the memory
    assert "--tools" not in unit  # the model server's own tools stay off


def test_the_model_runs_as_nobody_in_particular(units: dict[str, str]):
    unit = units["afw-assistant.service"]
    for line in ("DynamicUser=yes", "ProtectHome=tmpfs", "NoNewPrivileges=yes"):
        assert line in unit.splitlines()


def test_the_controller_gets_it_on_its_own_loopback(units: dict[str, str]):
    link = units["afw-assistant-link.service"]
    assert "-R 127.0.0.1:8090:/run/afw-assistant/model.sock ctrl01" in link
    assert "@" not in "".join(units.values())  # every placeholder was filled in


def test_downloads_are_pinned_and_checked():
    script = (HERE / "install.sh").read_text(encoding="utf-8")
    sums = [line.split("  ") for line in (HERE / "SHA256SUMS").read_text().splitlines()]
    assert all(len(digest) == 64 and name in script for digest, name in sums) and len(sums) == 2
    assert script.index("sha256sum --check") < script.index("tar -xzf")


@pytest.mark.parametrize("name", ["cases.yaml", "cases_second.yaml", "cases_final.yaml"])
def test_the_questions_are_well_formed(name: str):
    cases = yaml.safe_load((ROOT / "tests/assistant" / name).read_text(encoding="utf-8"))
    ids = [c["id"] for c in cases["cases"]]
    assert len(ids) == len(set(ids)) >= 40
    assert all(c["ask"] and isinstance(c["do"], list) for c in cases["cases"])
