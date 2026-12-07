#!/usr/bin/env python3
"""Ad-hoc, single-process asyncio attacker generator for a one-off 200-vs-189
scaled test (NOT part of the project; throwaway, stdlib only). One coroutine
per source IP (already aliased on this host), each doing a fixed number of
requests spread over DURATION so the controller's 30s/5s window pipeline gets
multiple windows per source. Kept to one process (not one-per-IP) because
ATK01 is a 1-vCPU/~700MB VM."""

from __future__ import annotations

import asyncio
import json
import os
import random
import ssl

TARGET_IP = os.environ.get("AFW_TARGET_IP", "10.77.30.10")
IP_PREFIX = os.environ["AFW_IP_PREFIX"]
START = int(os.environ["AFW_START"])
END = int(os.environ["AFW_END"])
REQS = int(os.environ.get("AFW_REQS", "5"))
DURATION = float(os.environ.get("AFW_DURATION", "75"))
SEED = int(os.environ.get("AFW_SEED", "1"))

random.seed(SEED)
_ctx = ssl._create_unverified_context()

SQLI = [
    "' OR '1'='1",
    "' UNION SELECT NULL,NULL,NULL--",
    "1; DROP TABLE cars--",
    "' OR SLEEP(2)--",
    "<script>alert(1)</script>",
    "../../../../etc/passwd",
]
PROBE_PATHS = [
    "/admin",
    "/.env",
    "/.git/config",
    "/backup.sql",
    "/phpmyadmin",
    "/wp-login.php",
    "/api/v1/users",
    "/config.php",
    "/server-status",
]
BAD_PASSWORDS = ["123456", "password", "admin", "letmein", "root", "qwerty"]

done = 0
errors = 0


async def do_request(source: str, method: str, path: str, body: dict | None = None) -> None:
    global done, errors
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                TARGET_IP, 443, ssl=_ctx, server_hostname=TARGET_IP, local_addr=(source, 0)
            ),
            timeout=5,
        )
        headers = f"Host: {TARGET_IP}\r\nConnection: close\r\n"
        payload = b""
        if body is not None:
            data = json.dumps(body).encode()
            headers += f"Content-Type: application/json\r\nContent-Length: {len(data)}\r\n"
            payload = data
        req = f"{method} {path} HTTP/1.1\r\n{headers}\r\n".encode() + payload
        writer.write(req)
        await writer.drain()
        await asyncio.wait_for(reader.read(4096), timeout=5)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        done += 1
    except Exception:
        errors += 1


async def attacker_worker(source: str) -> None:
    interval = DURATION / REQS
    for i in range(REQS):
        kind = i % 3
        if kind == 0:
            await do_request(source, "GET", f"/cars?city={random.choice(SQLI)}")
        elif kind == 1:
            await do_request(source, "POST", "/login", {"username": "admin", "password": random.choice(BAD_PASSWORDS)})
        else:
            await do_request(source, "GET", random.choice(PROBE_PATHS))
        await asyncio.sleep(max(0.1, interval + random.uniform(-0.5, 0.5)))


async def main() -> None:
    sources = [f"{IP_PREFIX}{i}" for i in range(START, END + 1)]
    await asyncio.gather(*(attacker_worker(s) for s in sources))
    print(json.dumps({"sources": len(sources), "requests_ok": done, "requests_err": errors}))


if __name__ == "__main__":
    asyncio.run(main())
