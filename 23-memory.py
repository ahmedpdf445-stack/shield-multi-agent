"""Three-layer agent memory.

* Short-term: per-scan session dict (in RAM, dies with the scan).
* Long-term: SQLite table of every vulnerability ever recorded.
* Episodic: "have I seen this before?" recall on top of long-term storage.
"""
from __future__ import annotations

import hashlib
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.models import Finding

DEFAULT_DB = Path(__file__).resolve().parent.parent / "data" / "shield_memory.db"


def fingerprint(finding: Finding) -> str:
    """Stable identity of a vulnerability across scans."""
    key = f"{finding.target}|{finding.category}|{finding.title}"
    return hashlib.sha256(key.encode()).hexdigest()[:16]


class ShortTermMemory:
    """Current scan session: a thread-safe dict of dicts."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._sessions: dict[str, dict[str, Any]] = {}

    def session(self, scan_id: str) -> dict[str, Any]:
        with self._lock:
            return self._sessions.setdefault(scan_id, {"findings": [], "notes": []})

    def append(self, scan_id: str, key: str, value: Any) -> None:
        with self._lock:
            self.session(scan_id).setdefault(key, []).append(value)

    def set(self, scan_id: str, key: str, value: Any) -> None:
        with self._lock:
            self.session(scan_id)[key] = value

    def clear(self, scan_id: str) -> None:
        with self._lock:
            self._sessions.pop(scan_id, None)


class LongTermMemory:
    """SQLite store of all past vulnerabilities."""

    def __init__(self, path: Path | str = DEFAULT_DB) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock, self._conn:
            self._conn.execute(
                """CREATE TABLE IF NOT EXISTS vulnerabilities (
                    fingerprint TEXT PRIMARY KEY, target TEXT, category TEXT, title TEXT,
                    severity INTEGER, first_seen TEXT, last_seen TEXT,
                    times_seen INTEGER, last_scan_id TEXT)"""
            )

    def get(self, fp: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM vulnerabilities WHERE fingerprint=?", (fp,)).fetchone()
        return dict(row) if row else None

    def upsert(self, fp: str, finding: Finding, scan_id: str) -> None:
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._lock, self._conn:
            if self.get(fp):
                self._conn.execute(
                    "UPDATE vulnerabilities SET last_seen=?, times_seen=times_seen+1, severity=?, "
                    "last_scan_id=? WHERE fingerprint=?",
                    (now, finding.severity, scan_id, fp),
                )
            else:
                self._conn.execute(
                    "INSERT INTO vulnerabilities VALUES (?,?,?,?,?,?,?,?,?)",
                    (fp, finding.target, finding.category, finding.title, finding.severity, now, now, 1, scan_id),
                )

    def all(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM vulnerabilities ORDER BY last_seen DESC").fetchall()
        return [dict(r) for r in rows]


class EpisodicMemory:
    """Remembers *episodes*: was this exact vulnerability seen in an earlier scan?"""

    def __init__(self, long_term: LongTermMemory) -> None:
        self._lt = long_term

    def recall(self, finding: Finding, scan_id: str) -> dict[str, Any]:
        """Look up the finding, then record this sighting. Returns the episode."""
        fp = fingerprint(finding)
        prior = self._lt.get(fp)
        reappeared = prior is not None and prior["last_scan_id"] != scan_id
        self._lt.upsert(fp, finding, scan_id)
        if reappeared:
            note = (
                f"This vulnerability REAPPEARED (first seen {prior['first_seen']}, "
                f"seen in {prior['times_seen']} earlier scan(s))"
            )
        else:
            note = "First time this vulnerability has been seen"
        return {
            "fingerprint": fp,
            "reappeared": reappeared,
            "times_seen": (prior["times_seen"] + 1) if prior else 1,
            "first_seen": prior["first_seen"] if prior else None,
            "note": note,
        }


class MemorySystem:
    """Facade bundling the three layers."""

    def __init__(self, db_path: Path | str = DEFAULT_DB) -> None:
        self.short = ShortTermMemory()
        self.long = LongTermMemory(db_path)
        self.episodic = EpisodicMemory(self.long)
