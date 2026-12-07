#!/usr/bin/env python3
"""Ad-hoc, lightweight concurrent-attacker generator for a one-off 50-vs-50 test
(NOT part of the project; throwaway, stdlib only). Each instance is one source
IP doing a mix of SQLi-looking probes, login brute-forcing, and path/content
discovery against the lab's own WAF -- recognisable attack signatures, kept
light enough to run 50 of these at once without external tools."""

from __future__ import annotations

import http.client
import json
import os
import random
import socket
import ssl
import time

TARGET_IP = os.environ.get("AFW_TARGET_IP", "10.77.30.10")
SOURCE = os.environ["AFW_SOURCES"]
DURATION = float(os.environ.get("AFW_DURATION", "60"))
SEED = int(os.environ.get("AFW_SEED", "1"))
SLEEP = float(os.environ.get("AFW_SLEEP", "0.3"))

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


def req(method: str, path: str, body: dict | None = None) -> int:
    try:
        sock = socket.create_connection((TARGET_IP, 443), timeout=4.0, source_address=(SOURCE, 0))
        tls = _ctx.wrap_socket(sock, server_hostname=TARGET_IP)
        conn = http.client.HTTPSConnection(TARGET_IP, 443, timeout=4.0, context=_ctx)
        conn.sock = tls
        headers = {}
        payload = None
        if body is not None:
            payload = json.dumps(body)
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        resp.read()
        return resp.status
    except OSError:
        return 0


def main() -> None:
    end = time.time() + DURATION
    i = 0
    while time.time() < end:
        kind = i % 3
        if kind == 0:
            req("GET", f"/cars?city={random.choice(SQLI)}")
        elif kind == 1:
            req("POST", "/login", {"username": "admin", "password": random.choice(BAD_PASSWORDS)})
        else:
            req("GET", random.choice(PROBE_PATHS))
        i += 1
        time.sleep(SLEEP)


if __name__ == "__main__":
    main()
