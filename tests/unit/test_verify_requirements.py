"""The requirements check must not wait for a proposal that was never applied to expire."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "verify_requirements.py"


def _load():
    spec = importlib.util.spec_from_file_location("verify_requirements", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _policy(kind: str, state: str, *hist: str) -> dict:
    return {"intent": {"kind": kind}, "state": state, "history": [{"to_state": s} for s in hist]}


def test_only_decisions_that_restrict_or_still_may_count_as_actions():
    act = _load().is_action
    assert act(_policy("rate_limit", "expired", "applying", "enforced", "expired"))
    assert act(_policy("rate_limit", "pending_approval", "validated", "pending_approval"))
    assert not act(_policy("rate_limit", "superseded", "pending_approval", "superseded"))
    assert not act(_policy("watch", "enforced", "enforced"))
    # replaced after it was in force: it did restrict somebody, so it must still be shown to end
    assert act(_policy("rate_limit", "superseded", "enforced", "superseded"))
