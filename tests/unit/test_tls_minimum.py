"""Every TLS connection the project makes or accepts requires TLS 1.2 or newer, whatever the
system's OpenSSL settings allow (CodeQL py/insecure-protocol)."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NEW_CONTEXT = re.compile(r"(\w+) = ssl\.(?:create_default_context|SSLContext)\(")


def test_every_tls_context_states_its_minimum_version():
    found = 0
    for folder in ("src", "traffic", "waf", "scripts"):
        for path in (ROOT / folder).rglob("*.py"):
            lines = path.read_text(encoding="utf-8").splitlines()
            for n, line in enumerate(lines):
                if "ssl.create_default_context(" not in line and "ssl.SSLContext(" not in line:
                    continue
                found += 1
                named = NEW_CONTEXT.search(line)
                assert named, f"{path}:{n + 1}: give the context a name and a minimum version"
                wanted = f"{named[1]}.minimum_version = ssl.TLSVersion.TLSv1_2"
                assert lines[n + 1].strip() == wanted, f"{path}:{n + 1}"
    assert found >= 7
