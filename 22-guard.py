"""Target authorization guard.

Every active tool (port scan, SQLi test, hidden-file discovery, subdomain
lookup) calls :func:`require_authorized` before touching the network. By
default only loopback and RFC1918 private targets are allowed. Anything else
is refused unless the caller passes an explicit ``authorized=True``.

This is a deliberate design decision: SHIELD is a learning/portfolio system,
not an attack tool. Scanning or injecting payloads into hosts you do not own is
illegal in most jurisdictions.
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)


class UnauthorizedTargetError(PermissionError):
    """Raised when a tool is pointed at a target outside the allowed scope."""


def extract_host(target: str) -> str:
    """Return the bare hostname/IP from ``host``, ``host:port`` or a URL."""
    if not target or not target.strip():
        raise ValueError("empty target")
    raw = target.strip()
    parsed = urlparse(raw if "://" in raw else f"//{raw}")
    host = parsed.hostname
    if not host:
        raise ValueError(f"cannot parse host from target {target!r}")
    return host.lower()


def extract_port(target: str) -> int | None:
    """Return the explicit port in ``target`` if there is one."""
    raw = target.strip()
    parsed = urlparse(raw if "://" in raw else f"//{raw}")
    try:
        return parsed.port
    except ValueError:
        return None


def _ip_allowed(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr.split("%")[0])
    except ValueError:
        return False
    return any(ip in net for net in PRIVATE_NETWORKS if ip.version == net.version)


def is_allowed_target(target: str) -> bool:
    """True when ``target`` is localhost, loopback or an RFC1918 address.

    Hostnames are resolved and *every* resolved address must be private.
    Unresolvable hostnames are refused.
    """
    host = extract_host(target)
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        ipaddress.ip_address(host)
        return _ip_allowed(host)
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    addrs = {info[4][0] for info in infos}
    return bool(addrs) and all(_ip_allowed(a) for a in addrs)


def require_authorized(target: str, authorized: bool = False, action: str = "scan") -> str:
    """Raise :class:`UnauthorizedTargetError` unless the target is in scope.

    Returns the normalized host so callers can reuse it.
    """
    host = extract_host(target)
    if authorized or is_allowed_target(target):
        return host
    raise UnauthorizedTargetError(
        f"Refusing to {action} {host!r}: not localhost/127.0.0.1/RFC1918. "
        "Pass authorized=True only if you own this target or have written permission."
    )
