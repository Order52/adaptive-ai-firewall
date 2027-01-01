"""Record fresh traffic for the session detector (docs/engineering/SESSION_DETECTOR.md).

48 new legitimate users on USR01 while the dashboard's web attacks run one after another through the
same host runner the dashboard uses. Monitor mode: nothing is enforced, so traffic is undisturbed.

usage: uv run python scripts/award/session_record.py DATASET_ID SEED           users and attacks
       uv run python scripts/award/session_record.py --hundred DATASET_ID SEED 100 users and attacks
       uv run python scripts/award/session_record.py --browse DATASET_ID SEED  free browsing only
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from measure_demo_attacks import SSH, control
from verify_requirements import ROOT, client, get

SCENARIOS = (
    "web-sqli-probe",
    "web-bruteforce-login",
    "web-credential-spraying",
    "web-xss-probe",
    "web-path-traversal",
    "web-command-injection",
    "web-content-discovery",
    "web-catalog-scraping",
    "web-distributed-guessing",
)
FIRST_USER = 100  # 10.77.20.100-.147; the runner's own background users are .200-.249
USERS_S = 1500
GROUPS = (  # users, generator settings (version 3; version 2 used those of commit cd903ae)
    (16, "AFW_MODE=personas AFW_PERSONA_SET=v3"),
    (16, "AFW_MODE=personas AFW_PERSONA_SET=v3 AFW_STYLE=compare"),
    (8, "AFW_MODE=personas AFW_PERSONA_SET=v2"),
    (4, "AFW_MODE=personas AFW_PERSONA_SET=v2 AFW_ARCHETYPES=household"),
    (4, "AFW_MODE=shared"),
)
HUNDRED = (  # 100 independent users (no "shared" group: that is one process)
    (40, "AFW_MODE=personas AFW_PERSONA_SET=v3"),
    (30, "AFW_MODE=personas AFW_PERSONA_SET=v3 AFW_STYLE=compare"),
    (20, "AFW_MODE=personas AFW_PERSONA_SET=v2"),
    (10, "AFW_MODE=personas AFW_PERSONA_SET=v2 AFW_ARCHETYPES=household"),
)
BROWSE_S = 600
BROWSE = (("fit", 48), ("line", 24))  # free browsers to learn from, and to place the line with
ATTACK_TYPES = {
    "web-sqli-probe": "sql_injection",
    "web-bruteforce-login": "credential_bruteforce",
    "web-credential-spraying": "credential_spraying",
    "web-xss-probe": "xss",
    "web-path-traversal": "path_traversal",
    "web-command-injection": "command_injection",
    "web-content-discovery": "content_discovery",
    "web-catalog-scraping": "scraping",
    "web-distributed-guessing": "credential_bruteforce_distributed",
}


def ssh(host: str, command: str, timeout: int = 60) -> str:
    return subprocess.run(  # noqa: S603
        [*SSH, host, command], capture_output=True, text=True, timeout=timeout, check=True
    ).stdout


def start_users(
    seed: int,
    groups: tuple[tuple[int, str], ...] = GROUPS,
    first: int = FIRST_USER,
    seconds: int = USERS_S,
) -> list[str]:
    scp = ["scp", *SSH[1:], str(ROOT / "traffic/benign_personas.py")]
    subprocess.run([*scp, "usr01:/tmp/session_users.py"], check=True, capture_output=True)  # noqa: S603
    users, lines, at = [], [], first
    for i, (n, settings) in enumerate(groups):
        ips = [f"10.77.20.{at + k}" for k in range(n)]
        at += n
        users += ips
        lines += [f"sudo ip addr add {ip}/24 dev ens3 2>/dev/null" for ip in ips]
        lines.append(
            f"{settings} AFW_SOURCES={','.join(ips)} AFW_DURATION={seconds} AFW_SEED={seed + i} "
            f"setsid nohup python3 /tmp/session_users.py >/tmp/session_{i}.log 2>&1 </dev/null &"
        )
    ssh("usr01", "\n".join(lines))
    return users


def run(scenario: str) -> list[str]:
    reply = control(f"start {scenario}")
    if reply["state"] == "error":
        raise RuntimeError(f"{scenario}: {reply['error']}")
    attacker = ""
    while True:
        time.sleep(4)
        state = control("status")
        attacker = state.get("attacker") or attacker
        if state["state"] in ("done", "error", "aborted"):
            break
    if state["state"] != "done" or not attacker:
        raise RuntimeError(f"{scenario}: {state}")
    if scenario != "web-distributed-guessing":
        return [attacker]
    head, last = attacker.rsplit(".", 1)
    return [f"{head}.{int(last) + k}" for k in range(8)]


def capture(dataset_id: str, seed: int, began: datetime, sources: list[dict[str, str]]) -> None:
    manifest = {
        "app_id": "rental",
        "start": began.isoformat(),
        "end": datetime.now(UTC).isoformat(),
        "scenario": "session detector recording",
        "seed": seed,
        "generator": "traffic/benign_personas.py; attacks by scripts/demo_attack.sh (demo-trigger)",
        "sources": sources,
    }
    with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
        json.dump(manifest, f)
        f.flush()
        subprocess.run(["scp", *SSH[1:], f.name, f"ctrl01:/tmp/{dataset_id}.json"], check=True)  # noqa: S603, S607
    print(
        ssh(
            "ctrl01",
            f"chmod 644 /tmp/{dataset_id}.json; sudo -u afwctl env -C /var/lib/afw "
            "AFW_CONFIG=/etc/afw/lab.yaml AFW_DATA_DIR=/var/lib/afw "
            "AFW_API_TOKENS_FILE=/etc/afw/secrets/api_tokens.yaml "
            f"/opt/afw/venv/bin/afw dataset capture {dataset_id} "
            f"--manifest /tmp/{dataset_id}.json --purpose demo",
            timeout=300,
        ),
        flush=True,
    )


def wait(began: datetime, seconds: int) -> None:
    time.sleep(max(0.0, seconds - (datetime.now(UTC) - began).total_seconds()) + 15)


def browse(dataset_id: str, seed: int) -> None:
    began = datetime.now(UTC)
    groups = tuple((n, "AFW_MODE=personas AFW_PERSONA_SET=v3") for _, n in BROWSE)
    users = start_users(seed, groups, seconds=BROWSE_S)
    wait(began, BROWSE_S)
    for name, n in BROWSE:
        mine, users = users[:n], users[n:]
        sources = [{"ip": ip, "role": "benign"} for ip in mine]
        capture(f"{dataset_id}-{name}", seed, began, sources)


def record(dataset_id: str, seed: int, groups: tuple[tuple[int, str], ...] = GROUPS) -> None:
    began = datetime.now(UTC)
    sources = [{"ip": ip, "role": "benign"} for ip in start_users(seed, groups)]
    # scraping is the one attack nothing else reveals, so it runs three times
    for s in (*SCENARIOS, "web-catalog-scraping", "web-catalog-scraping"):
        for ip in run(s):
            sources.append({"ip": ip, "role": "attack", "attack_type": ATTACK_TYPES[s]})
        print(datetime.now(UTC).strftime("%H:%M:%S"), s, sources[-1]["ip"], flush=True)
    wait(began, USERS_S)
    capture(dataset_id, seed, began, sources)


if __name__ == "__main__":
    with client() as c:
        if get(c, "/api/health")["mode"] != "monitor":
            raise SystemExit("the recording needs monitor mode")
    if sys.argv[1] == "--browse":
        browse(sys.argv[2], int(sys.argv[3]))
    elif sys.argv[1] == "--hundred":
        record(sys.argv[2], int(sys.argv[3]), HUNDRED)
    else:
        record(sys.argv[1], int(sys.argv[2]))
