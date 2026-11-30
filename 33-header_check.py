"""Check a web target for missing HTTP security headers."""
from __future__ import annotations

import requests

from core.guard import require_authorized

# header -> (severity, why it matters)
SECURITY_HEADERS: dict[str, tuple[int, str]] = {
    "Content-Security-Policy": (5, "No CSP: injected scripts run unrestricted (XSS impact)"),
    "X-Frame-Options": (4, "Page can be framed: clickjacking"),
    "X-Content-Type-Options": (3, "MIME sniffing not disabled"),
    "Referrer-Policy": (2, "Full URLs may leak via the Referer header"),
    "Strict-Transport-Security": (4, "No HSTS: HTTPS downgrade possible"),
}


def header_check(url: str, authorized: bool = False, timeout: float = 4.0) -> dict:
    """Fetch ``url`` and report which security headers are missing.

    HSTS is only expected (and only reported) for https:// URLs.
    """
    require_authorized(url, authorized, "header-check")
    if "://" not in url:
        url = f"http://{url}"
    resp = requests.get(url, timeout=timeout, allow_redirects=False)
    missing = []
    for name, (severity, why) in SECURITY_HEADERS.items():
        if name == "Strict-Transport-Security" and not url.startswith("https://"):
            continue
        if name not in resp.headers:
            missing.append({"header": name, "severity": severity, "why": why})
    return {"url": url, "status": resp.status_code, "server": resp.headers.get("Server"), "missing": missing}
