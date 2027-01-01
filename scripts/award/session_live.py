"""W5 (docs/engineering/SESSION_DETECTOR.md): ten new users against ten attacks, live, in auto mode.

Ten legitimate users browse throughout while ten attacks from the dashboard's own list run one after
another. Records who was restricted, why, and how fast. Always restores monitor mode.

usage: uv run python scripts/award/session_live.py OUT.json SEED
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from session_record import SCENARIOS, start_users

from measure_demo_attacks import measure  # isort: skip
from verify_requirements import client, get, post  # isort: skip

USERS = (
    (3, "AFW_MODE=personas AFW_PERSONA_SET=v3"),
    (3, "AFW_MODE=personas AFW_PERSONA_SET=v3 AFW_STYLE=compare"),
    (2, "AFW_MODE=personas AFW_PERSONA_SET=v2"),
    (1, "AFW_MODE=personas AFW_PERSONA_SET=v2 AFW_ARCHETYPES=household"),
    (1, "AFW_MODE=shared"),
)
# Scraping first: only behaviour reveals it, so it must run while every user is surely active.
ATTACKS = ("web-catalog-scraping", *(s for s in SCENARIOS if s != "web-catalog-scraping"))


def main(out: Path, seed: int) -> None:
    users = start_users(seed, USERS, first=150)
    results = []
    with client() as c:
        post(c, "/api/mode", {"mode": "auto"})
        try:
            for s in (*ATTACKS, "net-portscan"):
                results.append(measure(c, s))
                r = results[-1]
                print(s, r["contained"], r["legitimate_sources_restricted"], flush=True)
                seen = {ip: len(get(c, "/api/events", source=ip, limit=1000)) for ip in users}
                out.write_text(
                    json.dumps({"users_and_requests": seen, "attacks": results}, indent=2) + "\n"
                )
        finally:
            post(c, "/api/mode", {"mode": "monitor"})


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), int(sys.argv[2]))
