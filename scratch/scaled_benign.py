#!/usr/bin/env python3
"""Ad-hoc, single-process asyncio benign-traffic generator for a one-off
200-vs-189 scaled test (NOT part of the project; throwaway, stdlib only).
One coroutine per source IP (already aliased on this host), each doing a
fixed number of ordinary rental-app requests spread over DURATION."""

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
SEED = int(os.environ.get("AFW_SEED", "2"))

random.seed(SEED)
_ctx = ssl._create_unverified_context()

CAR_IDS = ["1", "2", "3", "4", "5"]
GET_PATHS = ["/health", "/", "/cars", "/bookings"]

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


async def benign_worker(source: str) -> None:
    interval = DURATION / REQS
    for i in range(REQS):
        kind = i % 4
        if kind == 0:
            await do_request(source, "GET", "/health")
        elif kind == 1:
            await do_request(source, "GET", "/cars")
        elif kind == 2:
            await do_request(source, "GET", f"/cars/{random.choice(CAR_IDS)}")
        else:
            await do_request(source, "GET", random.choice(GET_PATHS))
        await asyncio.sleep(max(0.1, interval + random.uniform(-0.5, 0.5)))


async def main() -> None:
    sources = [f"{IP_PREFIX}{i}" for i in range(START, END + 1)]
    await asyncio.gather(*(benign_worker(s) for s in sources))
    print(json.dumps({"sources": len(sources), "requests_ok": done, "requests_err": errors}))


if __name__ == "__main__":
    asyncio.run(main())
