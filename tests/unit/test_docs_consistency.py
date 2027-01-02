"""Current docs must not repeat statements that the recorded evidence contradicts."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

# file -> phrases that were stale. Dated records keep their wording and are not listed.
STALE = {
    "README.md": ["does **not** yet have is attack-side evaluation", "ADR-001…046"],
    "docs/PATH_TO_PRODUCTION.md": [
        "attack recall unmeasured",
        "cannot clear its own false positives",
    ],
    "docs/SECURITY_AND_LIMITATIONS.md": ["not yet observed live", "still need more team runs"],
    "docs/PROJECT_STATUS.md": [
        "D5 new-family comparison is blocked",
        "value under attack BLOCKED-EXT",
        "attack-side methodology unexercised",
        "Gate B BLOCKED-EXT",
        "Online learning cannot correct",
    ],
    "docs/THREAT_MODEL.md": ["4+ colluding"],
    "docs/VALIDATION_MATRIX.md": ["4+ colluding", "insufficient runs) |"],
    "docs/FINAL_REPORT.md": ["not yet scored", "needs one more run"],
    "docs/AI_RESEARCH.md": ["Attack side **BLOCKED-EXT**"],
    "docs/RESULTS.md": ["No adversarial evaluation yet"],
    "docs/SLO.md": ["needs the\nteam's attack runs"],
    "docs/ARCHITECTURE.md": ["ADR-001…044"],
    "docs/DEPLOYMENT.md": ["442 tests"],
}


@pytest.mark.parametrize("name", STALE)
def test_no_stale_phrase(name: str) -> None:
    text = (ROOT / name).read_text(encoding="utf-8")
    assert [p for p in STALE[name] if p in text] == []


@pytest.mark.parametrize("name", ["README.md", "docs/ARCHITECTURE.md"])
def test_adr_range_is_current(name: str) -> None:
    decisions = (ROOT / "docs/ARCHITECTURE_DECISIONS.md").read_text(encoding="utf-8")
    last = max(re.findall(r"^\| (ADR-\d{3})", decisions, re.M))
    assert f"ADR-001…{last[4:]}" in (ROOT / name).read_text(encoding="utf-8")


@pytest.mark.parametrize("name", STALE)
def test_cited_evidence_exists(name: str) -> None:
    text = (ROOT / name).read_text(encoding="utf-8")
    cited = re.findall(r"artifacts/evidence/[\w./-]*[\w/]", text)
    assert [p for p in cited if not (ROOT / p).exists()] == []


def test_restore_runbook_removes_wal_safety_copy() -> None:
    runbook = (ROOT / "docs/runbooks/backup-restore.md").read_text(encoding="utf-8")
    assert "pre-restore-<stamp>.sqlite3-wal'" in runbook


def test_qa_cases_name_tests_that_exist() -> None:
    text = (ROOT / "docs/qa/TEST_CASES.md").read_text(encoding="utf-8")
    cited = set(re.findall(r"`(?:tests/\w+/)?(test_\w+\.py)`", text))
    have = {p.name for p in (ROOT / "tests").rglob("test_*.py")}
    assert cited and cited <= have, cited - have
