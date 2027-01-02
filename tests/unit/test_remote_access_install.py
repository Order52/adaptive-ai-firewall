"""The remote-access installer must refuse anything wider than named Tailscale computers."""

import re
import subprocess
import sys
from pathlib import Path

import pytest

INSTALL = Path(__file__).resolve().parents[2] / "lab/host/remote-access/install.sh"


def _parse(value: str) -> subprocess.CompletedProcess[str]:
    """Run the address check exactly as the script embeds it."""
    code = re.search(r"ALLOW=.*?<<'PY'\n(.*?)\nPY", INSTALL.read_text(encoding="utf-8"), re.DOTALL)
    assert code
    return subprocess.run(
        [sys.executable, "-", value], input=code[1], capture_output=True, text=True
    )


def test_single_tailscale_addresses_are_accepted_once_each():
    out = _parse("100.64.0.9, 100.64.0.3,100.64.0.9")
    assert out.returncode == 0
    assert out.stdout.split() == ["100.64.0.3", "100.64.0.9"]


@pytest.mark.parametrize(
    "value",
    [
        "0.0.0.0/0",
        "0.0.0.0",
        "100.64.0.0/10",
        "192.168.0.5",
        "10.77.10.10",
        "any",
        "100.64.0.9,",
        "::1",
    ],
)
def test_networks_and_other_addresses_are_refused(value: str):
    out = _parse(value)
    assert out.returncode != 0 and not out.stdout.strip()


def test_script_parses():
    for script in INSTALL.parent.glob("*.sh"):
        assert subprocess.run(["/bin/bash", "-n", str(script)]).returncode == 0
