"""SSH bridge to the host's demo-attack control script (ADR-046).

The controller never runs an attack tool itself and never talks to ATK01 directly.
It only ever sends one of three fixed words — ``start <scenario_id>``, ``status`` or
``abort`` — over SSH to the host, using a key whose ``authorized_keys`` entry forces
``scripts/demo_control.sh`` on the host side no matter what is requested (see
``docs/engineering/ADR-046`` and ``scripts/demo_control.sh``). That script owns the
actual scenario journal, the attack-tool invocation on ATK01, and the dataset capture;
this module is a thin, narrowly-typed client for it. ``scenario_id`` is checked against
``cfg.demo.scenarios`` *before* any SSH call is made, so a bug here cannot smuggle an
arbitrary string into the remote shell beyond that fixed allow-list.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from typing import Any

from afw.config import DemoConfig


class DemoDisabled(RuntimeError):
    pass


class DemoRefused(RuntimeError):
    pass


@dataclass(frozen=True)
class DemoResult:
    state: str  # idle|starting|running|capturing|done|aborted|error|disabled
    detail: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {"state": self.state, **self.detail}


def _ssh_argv(cfg: DemoConfig, remote_command: str) -> list[str]:
    return [
        "ssh",
        "-i",
        str(cfg.ssh_key_file),
        "-o",
        f"UserKnownHostsFile={cfg.ssh_known_hosts_file}",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "BatchMode=yes",
        "-o",
        f"ConnectTimeout={int(cfg.ssh_timeout_s)}",
        f"{cfg.ssh_user}@{cfg.host}",
        remote_command,
    ]


def _call(cfg: DemoConfig, remote_command: str) -> DemoResult:
    """``remote_command`` must already be one of the three fixed forms; the host's
    forced command is the real enforcement, this is defence in depth, not the boundary."""
    try:
        proc = subprocess.run(  # noqa: S603 (argv list, no shell, fixed executable)
            _ssh_argv(cfg, remote_command),
            capture_output=True,
            text=True,
            timeout=cfg.ssh_timeout_s + 5,
        )
    except subprocess.TimeoutExpired:
        return DemoResult("error", {"error": f"ssh timed out after {cfg.ssh_timeout_s + 5:.0f}s"})
    except OSError as exc:
        return DemoResult("error", {"error": f"could not run ssh: {exc}"})
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout or "").strip()[:2000] or f"ssh exited {proc.returncode}"
        return DemoResult("error", {"error": msg})
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return DemoResult("error", {"error": f"unreadable host response: {proc.stdout[:500]!r}"})
    if not isinstance(payload, dict) or "state" not in payload:
        return DemoResult("error", {"error": f"malformed host response: {payload!r}"})
    state = str(payload.pop("state"))
    return DemoResult(state, payload)


def start(cfg: DemoConfig, scenario_id: str) -> DemoResult:
    if not cfg.enabled:
        raise DemoDisabled("the dashboard demo feature is disabled (demo.enabled: false)")
    # The command is built from the configured name, never from the text of the request.
    allowed = next((s for s in cfg.scenarios if s == scenario_id), None)
    if allowed is None:
        raise DemoRefused(f"{scenario_id!r} is not an allowed demo scenario")
    return _call(cfg, f"start {allowed}")


def status(cfg: DemoConfig) -> DemoResult:
    if not cfg.enabled:
        return DemoResult("disabled", {})
    return _call(cfg, "status")


def abort(cfg: DemoConfig) -> DemoResult:
    if not cfg.enabled:
        raise DemoDisabled("the dashboard demo feature is disabled (demo.enabled: false)")
    return _call(cfg, "abort")
