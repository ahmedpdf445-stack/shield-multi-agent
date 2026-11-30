"""TCP connect scan of the 20 most common ports (socket only, no nmap)."""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor
from typing import Iterable

from core.guard import require_authorized

TOP_20_PORTS: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
    443: "https", 445: "smb", 993: "imaps", 995: "pop3s", 1723: "pptp",
    3306: "mysql", 3389: "rdp", 5900: "vnc", 8080: "http-alt",
}


def _probe(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def port_scan(
    target: str,
    extra_ports: Iterable[int] = (),
    timeout: float = 0.5,
    authorized: bool = False,
) -> list[dict]:
    """Scan the top-20 ports (plus ``extra_ports``) and return the open ones.

    Raises :class:`core.guard.UnauthorizedTargetError` for out-of-scope targets.
    """
    host = require_authorized(target, authorized, "port-scan")
    ports = dict(TOP_20_PORTS)
    for p in extra_ports:
        ports.setdefault(int(p), "unknown")
    with ThreadPoolExecutor(max_workers=20) as pool:
        results = list(pool.map(lambda p: (p, _probe(host, p, timeout)), sorted(ports)))
    return [{"port": p, "service": ports[p], "state": "open"} for p, ok in results if ok]
