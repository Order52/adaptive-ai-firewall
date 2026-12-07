#!/usr/bin/env python3
"""Tiny JSON state-file helper for scripts/demo_control.sh and demo_attack.sh (ADR-046).

Kept separate from the ``afw`` package deliberately: this is operator tooling for the
dashboard demo-attack feature, not part of the controller's own trusted code path.

Usage:
  _demo_state.py read <path>          prints the file's JSON, or {"state": "idle"} if missing
  _demo_state.py state <path>         prints just the "state" field (or "idle")
  _demo_state.py write <path> <json>  validates <json> and writes it to <path>
  _demo_state.py escape <string>      prints <string> as a JSON string literal
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print("usage: _demo_state.py read|state|write|escape <path> [json]", file=sys.stderr)
        return 2
    cmd, path = argv[1], argv[2]
    if cmd == "read":
        try:
            print(Path(path).read_text())
        except FileNotFoundError:
            print('{"state": "idle"}')
        return 0
    if cmd == "state":
        try:
            print(json.loads(Path(path).read_text()).get("state", "idle"))
        except (FileNotFoundError, json.JSONDecodeError):
            print("idle")
        return 0
    if cmd == "write":
        if len(argv) < 4:
            print("write needs a json argument", file=sys.stderr)
            return 2
        data = json.loads(argv[3])  # refuses malformed JSON before anything is written
        Path(path).write_text(json.dumps(data))
        return 0
    if cmd == "escape":
        print(json.dumps(path))  # here "path" is just the string to escape
        return 0
    print(f"unknown command: {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
