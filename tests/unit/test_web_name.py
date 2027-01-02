"""FW01's pages learn one more address; their login check must stay on (ADR-058)."""

import ipaddress

import pytest

from afw.lab.provision_webname import SCRIPT, set_web_name


class FakeShell:
    def __init__(self, answer: str) -> None:
        self.answer, self.cmds, self.files = answer, [], {}

    def run(self, cmd: str, timeout: float = 120, check: bool = True) -> str:
        self.cmds.append(cmd)
        return self.answer if cmd.startswith("php") else ""

    def write_file(self, path: str, data: bytes, mode: str = "0644") -> None:
        self.files[path] = (data, mode)


def test_adds_the_address_and_removes_the_script():
    sh = FakeShell("AFWNAMES=[fw.example 100.64.0.9]\nAFWCHECK=on\n")
    assert set_web_name(sh, "100.64.0.9", log=lambda _: None) == ["fw.example", "100.64.0.9"]
    assert f"php {SCRIPT} add 100.64.0.9" in sh.cmds
    assert sh.cmds[-1] == f"rm -f {SCRIPT}" and sh.files[SCRIPT][1] == "0600"


@pytest.mark.parametrize(
    "answer",
    ["", "AFWNAMES=[100.64.0.9]\nAFWCHECK=off\n", "AFWNAMES=[other]\nAFWCHECK=on\n"],
)
def test_an_unconfirmed_change_or_a_disabled_check_is_an_error(answer: str):
    sh = FakeShell(answer)
    with pytest.raises(RuntimeError):
        set_web_name(sh, "100.64.0.9", log=lambda _: None)
    assert sh.cmds[-1] == f"rm -f {SCRIPT}"


def test_remove_must_really_remove():
    with pytest.raises(RuntimeError):
        set_web_name(FakeShell("AFWNAMES=[100.64.0.9]\nAFWCHECK=on\n"), "100.64.0.9", remove=True)


@pytest.mark.parametrize("bad", ["fw01; reboot", "*", "", "100.64.0.0/10"])
def test_only_a_single_address_reaches_the_firewall(bad: str):
    sh = FakeShell("")
    with pytest.raises(ipaddress.AddressValueError):
        set_web_name(sh, bad)
    assert not sh.cmds and not sh.files


def test_script_never_turns_the_check_off():
    from afw.lab.provision_fw import ASSETS

    php = (ASSETS / "afw-web-name.php").read_text(encoding="utf-8")
    assert php.count("nohttpreferercheck") == 1 and "isset($webgui->nohttpreferercheck)" in php
