"""Subdomain discovery by resolving a small wordlist with the system resolver."""
from __future__ import annotations

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor

from core.guard import extract_host, require_authorized

WORDLIST = ("www", "mail", "dev", "staging", "test", "api", "admin", "vpn", "internal", "git")


def _resolve(name: str) -> tuple[str, str | None]:
    try:
        return name, socket.gethostbyname(name)
    except OSError:
        return name, None


def get_subdomains(target: str, authorized: bool = False) -> list[dict]:
    """Resolve ``<word>.<host>`` for a small wordlist.

    Not applicable to raw IP targets (returns an empty list).
    """
    host = require_authorized(target, authorized, "subdomain lookup")
    try:
        ipaddress.ip_address(host)
        return []
    except ValueError:
        pass
    host = extract_host(host)
    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(_resolve, [f"{w}.{host}" for w in WORDLIST]))
    return [{"subdomain": n, "address": a} for n, a in results if a]
