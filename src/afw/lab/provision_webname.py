"""Name one more address under which FW01's own pages accept a login (ADR-058).

OPNsense refuses a login whose HTTP referer is an address it does not know. Opening its pages
through a listener on the lab host therefore needs that host's address in *Alternate Hostnames*.
The check itself stays on.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from typing import Protocol

from afw.lab.provision_fw import ASSETS

SCRIPT = "/tmp/afw-web-name.php"  # noqa: S108 - on FW01, root only, removed after use


class Shell(Protocol):
    def run(self, cmd: str, timeout: float = 120, check: bool = True) -> str: ...
    def write_file(self, path: str, data: bytes, mode: str = "0644") -> None: ...


def set_web_name(
    sh: Shell, address: str, *, remove: bool = False, log: Callable[[str], None] = print
) -> list[str]:
    """Return the names in force afterwards, as FW01 reports them."""
    ip = str(ipaddress.IPv4Address(address))
    sh.write_file(SCRIPT, (ASSETS / "afw-web-name.php").read_bytes(), "0600")
    try:
        out = sh.run(f"php {SCRIPT} {'remove' if remove else 'add'} {ip}")
    finally:
        sh.run(f"rm -f {SCRIPT}", check=False)
    m = re.search(r"AFWNAMES=\[([^\]]*)\]", out)
    if m is None or "AFWCHECK=on" not in out:
        raise RuntimeError(f"FW01 did not confirm the change, or its referer check is off: {out}")
    names = m[1].split()
    if (ip in names) is remove:
        raise RuntimeError(f"FW01 still reports {names}")
    log(f"FW01: alternate hostnames now {names or 'none'}; referer check on")
    return names
