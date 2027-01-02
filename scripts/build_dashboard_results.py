"""Write the dashboard's "measured results" card from committed evidence.

    uv run python scripts/build_dashboard_results.py

No figure is typed by hand: tests/unit/test_learning_page.py fails if the two differ.
"""

from __future__ import annotations

import json
import statistics
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = Path("artifacts/evidence/session-detector-2027-01-01/v3/hundred-users-20270101.json")
TARGET = ROOT / "src/afw/dashboard/static/results.json"


def build() -> dict[str, Any]:
    report = json.loads((ROOT / EVIDENCE).read_text(encoding="utf-8"))
    s, sources = report["summary"], report["sources"]
    alone = s["attack_types_without_waf_refused_requests"]
    kinds = s["attack_types"]
    seconds = [
        x["flagged_after_s"]
        for x in sources
        if x["role"] != "benign" and x["flagged_after_s"] is not None
    ]
    return {
        "date": "2027-01-01",
        "evidence": str(EVIDENCE),
        "requests": sum(x["requests"] for x in sources if x["role"] == "benign"),
        "users": {
            "total": s["legitimate_users_judged"],
            "flagged": s["legitimate_users_flagged"],
            "upper_bound_95": s["legitimate_flagged_ci95"][1],
        },
        "attackers": {
            "sources": sum(k["sources"] for k in kinds.values()),
            "judged": sum(k["judged"] for k in kinds.values()),
            "recognised": sum(k["flagged"] for k in kinds.values()),
            "median_seconds": statistics.median(seconds),
        },
        "attacks": [
            {
                "type": name,
                "sources": k["sources"],
                "judged": k["judged"],
                "recognised": k["flagged"],
                "median_seconds": k["median_seconds"],
                "alone_judged": alone[name]["judged"],
                "alone_recognised": alone[name]["flagged"],
                "alone_median_seconds": alone[name]["median_seconds"],
            }
            for name, k in kinds.items()
        ],
    }


if __name__ == "__main__":
    TARGET.write_text(json.dumps(build(), indent=1) + "\n", encoding="utf-8")
    print(f"written: {TARGET.relative_to(ROOT)}")
