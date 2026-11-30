"""Look for commonly exposed files and admin paths (GET only, small fixed list)."""
from __future__ import annotations

import uuid

import requests

from core.guard import require_authorized

# path -> (severity, category, description)
CANDIDATES: dict[str, tuple[int, str, str]] = {
    "/.env": (9, "secret_file", "Environment file with credentials"),
    "/.git/HEAD": (8, "hidden_file", "Exposed git repository metadata"),
    "/backup.zip": (8, "hidden_file", "Downloadable site backup"),
    "/config.php.bak": (8, "secret_file", "Backup of a configuration file"),
    "/admin/": (5, "hidden_file", "Administration panel reachable"),
    "/phpinfo.php": (5, "hidden_file", "phpinfo() page leaks configuration"),
    "/robots.txt": (1, "hidden_file", "robots.txt (informational)"),
}


def find_hidden_files(base_url: str, authorized: bool = False, timeout: float = 3.0) -> list[dict]:
    """Return candidates that answer HTTP 200 with content that differs from a soft-404."""
    require_authorized(base_url, authorized, "hidden-file discovery")
    if "://" not in base_url:
        base_url = f"http://{base_url}"
    base = base_url.rstrip("/")
    baseline = requests.get(f"{base}/{uuid.uuid4().hex}", timeout=timeout, allow_redirects=False)
    found = []
    for path, (severity, category, desc) in CANDIDATES.items():
        try:
            r = requests.get(base + path, timeout=timeout, allow_redirects=False)
        except requests.RequestException:
            continue
        soft_404 = baseline.status_code == 200 and r.text == baseline.text
        if r.status_code == 200 and r.content and not soft_404:
            found.append(
                {"path": path, "severity": severity, "category": category, "description": desc, "bytes": len(r.content)}
            )
    return found
