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


@pytest.fixture(scope="module")
def units(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The unit files the installer really writes, for two named computers."""
    out = tmp_path_factory.mktemp("units")
    env = {"PATH": "/usr/bin:/bin", "AFW_UNITS_ONLY": str(out), "AFW_LISTEN": "100.64.0.1"}
    subprocess.run(
        ["/bin/bash", str(INSTALL), "--allow", "100.64.0.9,100.64.0.3"],
        env=env,
        check=True,
        capture_output=True,
    )
    return out


def test_every_listener_is_locked_to_the_named_computers(units: Path):
    sockets = sorted(units.glob("*.socket"))
    assert len(sockets) == 6
    for s in sockets:
        lines = s.read_text(encoding="utf-8").splitlines()
        assert [x for x in lines if x.startswith("IPAddress")] == [
            "IPAddressDeny=any",
            "IPAddressAllow=100.64.0.3 100.64.0.9",
        ], s.name
        assert "BindToDevice=tailscale0" in lines, s.name
        listen = [x for x in lines if x.startswith("Listen")]
        assert len(listen) == 1 and listen[0].startswith("ListenStream=100.64.0.1:"), s.name


def test_desktops_answer_only_their_own_page(units: Path):
    """Any website in an allowed computer's browser could otherwise drive the desktop."""
    script = (INSTALL.parent / "afw-novnc.sh").read_text(encoding="utf-8")
    assert '--auth-plugin=ExpectOrigin --auth-source="$origins"' in script
    for name, node, port in (("usr01", "USR01", 16901), ("desk01", "DESK01", 16902)):
        unit = (units / f"afw-novnc-{name}.service").read_text(encoding="utf-8")
        assert f"afw-novnc.sh {node} {port} 100.64.0.1\n" in unit


def test_working_listeners_are_removed_only_after_the_new_ones_are_checked():
    main = INSTALL.read_text(encoding="utf-8").split("socket_unit() {")[1]
    check = main.index("systemd-analyze verify --recursive-errors=yes")
    assert check < main.index("\nremove_sockets\n") < main.index("systemctl enable")
