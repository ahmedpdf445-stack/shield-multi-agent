"""Safe, error-based SQL injection probe.

Safety properties:
* guarded: refuses non-local targets unless explicitly authorized;
* read-only payloads only (quote breakers and tautologies; no UNION, no stacked
  queries, no time-based sleeps, nothing that writes);
* a hard cap on requests per scan.
"""
from __future__ import annotations

import re
from urllib.parse import quote

import requests

from core.guard import require_authorized

PAYLOADS = ("'", "' OR '1'='1' -- ", '" OR "1"="1')
PROBE_PATHS = ("/search?q=", "/item?id=", "/products?id=")
MAX_REQUESTS = 12
ERROR_SIGNATURES = re.compile(
    r"(you have an error in your sql syntax|sqlite3?\.operationalerror|unclosed quotation mark|"
    r"sqlstate\[|psycopg2?\.|ora-\d{5}|syntax error at or near|unterminated quoted string)",
    re.IGNORECASE,
)


def sql_test(base_url: str, authorized: bool = False, timeout: float = 3.0) -> list[dict]:
    """Probe well-known query parameters for SQL error disclosure."""
    require_authorized(base_url, authorized, "SQL injection test")
    if "://" not in base_url:
        base_url = f"http://{base_url}"
    base = base_url.rstrip("/")
    findings: list[dict] = []
    sent = 0
    for path in PROBE_PATHS:
        try:
            baseline = requests.get(f"{base}{path}1", timeout=timeout, allow_redirects=False)
        except requests.RequestException:
            continue
        sent += 1
        if baseline.status_code == 404 or ERROR_SIGNATURES.search(baseline.text):
            continue
        for payload in PAYLOADS:
            if sent >= MAX_REQUESTS:
                return findings
            try:
                r = requests.get(f"{base}{path}{quote(payload)}", timeout=timeout, allow_redirects=False)
            except requests.RequestException:
                continue
            sent += 1
            match = ERROR_SIGNATURES.search(r.text)
            if match:
                findings.append(
                    {"path": path.split("?")[0], "param": path.split("?")[1].rstrip("="), "payload": payload,
                     "signature": match.group(0), "status": r.status_code}
                )
                break
    return findings
