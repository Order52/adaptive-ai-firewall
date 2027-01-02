"""Give FW01's root account a new password through OPNsense's own user API.

For when the stored password is no longer the current one: the lab tools then cannot log in on the
serial console. Uses the root *provisioner* key (host-side only, ADR-017). Only the password field
is sent, so nothing else on the account changes, and FW01 keeps running.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path

import httpx

from afw.lab.provision_ids import SECRETS, _post, _rows

MIN_LENGTH = 12
STORE = SECRETS / "opnsense" / "root.password"


def problem(password: str, *, allow_short: bool = False) -> str | None:
    """Why this password cannot be used, or None. It is also typed on a serial console."""
    if not password:
        return "it is empty"
    if len(password) < MIN_LENGTH and not allow_short:
        return f"use at least {MIN_LENGTH} characters, or --allow-short on an isolated lab"
    if not all("!" <= ch <= "~" for ch in password):
        return "use only letters, digits and signs found on a US keyboard, without spaces"
    return None


def reset_root(
    c: httpx.Client,
    password: str,
    *,
    allow_short: bool = False,
    store: Path = STORE,
    log: Callable[[str], None] = print,
) -> None:
    """Set the password on FW01, then make it the stored one.

    It is written next to the stored one first: if the answer from FW01 is lost, the password that
    may now be in force is not lost with it.
    """
    if why := problem(password, allow_short=allow_short):
        raise ValueError(why)
    found = [u for u in _rows(c, "/auth/user/search") if u.get("name") == "root"]
    if len(found) != 1:
        raise RuntimeError(f"expected one root account on FW01, found {len(found)}")
    pending = store.with_name(store.name + ".new")
    pending.unlink(missing_ok=True)
    with os.fdopen(os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write(password)
    try:
        answer = _post(
            c,
            f"/auth/user/set/{found[0]['uuid']}",
            {"user": {"name": "root", "password": password}},
        )
    except httpx.TransportError as exc:
        raise RuntimeError(
            f"no answer from FW01 ({type(exc).__name__}); the new password may be in force. "
            f"It is kept in {pending}"
        ) from None
    except (RuntimeError, httpx.HTTPStatusError) as exc:
        pending.unlink()
        reason = exc.response.status_code if isinstance(exc, httpx.HTTPStatusError) else exc
        raise RuntimeError(f"FW01 refused the change: {reason}") from None
    if answer.get("result") != "saved":
        raise RuntimeError(f"unexpected answer from FW01; the new password is kept in {pending}")
    pending.replace(store)
    log(f"FW01 root password changed; stored in {store}")
