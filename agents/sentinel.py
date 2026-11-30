"""Sentinel: monitoring agent. Detects brute force and SQL injection attempts in logs.

The telemetry here is *simulated* (see :func:`simulate_logs`). Detection logic
in :meth:`Sentinel.analyze_logs` is real and works on any list of log lines in
the same format.
"""
from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from agents.base import BaseAgent
from core.models import AgentState, Finding, Message, MessageType

FAILED_LOGIN = re.compile(r"^(?P<ts>\S+) sshd\[\d+\]: Failed password for (?P<user>\S+) from (?P<ip>[\d.]+)")
HTTP_LINE = re.compile(r'^(?P<ts>\S+) (?P<ip>[\d.]+) "(?P<method>[A-Z]+) (?P<path>.+?) HTTP/1\.1" (?P<status>\d{3})')
SQLI_PATTERN = re.compile(
    r"('|%27)\s*(or|and)\s*('|%27|\d)|union(\s|\+|%20)+select|--\s*$|;\s*drop\s+table|sleep\(\d+\)",
    re.IGNORECASE,
)
BRUTE_FORCE_THRESHOLD = 5  # failures from one source...
BRUTE_FORCE_WINDOW = timedelta(seconds=60)  # ...within this window


def simulate_logs(now: datetime | None = None) -> list[str]:
    """Generate a deterministic mix of benign traffic and two attack patterns."""
    now = now or datetime.now(timezone.utc)
    lines: list[str] = []
    for i in range(3):
        t = (now - timedelta(seconds=300 - i * 40)).isoformat(timespec="seconds")
        lines.append(f'{t} 10.0.0.{20 + i} "GET /index.html HTTP/1.1" 200')
    for i in range(14):  # brute force from a documentation-range (TEST-NET-3) address
        t = (now - timedelta(seconds=120 - i * 3)).isoformat(timespec="seconds")
        lines.append(f"{t} sshd[{4000 + i}]: Failed password for admin from 203.0.113.50 port {50000 + i} ssh2")
    t = (now - timedelta(seconds=30)).isoformat(timespec="seconds")
    lines.append(f"{t} sshd[4100]: Accepted password for deploy from 10.0.0.5 port 50222 ssh2")
    for i, p in enumerate(("/search?q=1' OR '1'='1' --", "/item?id=1 UNION SELECT username,password FROM users")):
        t = (now - timedelta(seconds=20 - i * 5)).isoformat(timespec="seconds")
        lines.append(f'{t} 198.51.100.23 "GET {p} HTTP/1.1" 500')
    return lines


class Sentinel(BaseAgent):
    """Watches (simulated) logs and reports attack patterns as VULN_FOUND."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__("sentinel", "Monitoring: brute force, SQLi attempts", *args, **kwargs)

    def analyze_logs(self, lines: list[str]) -> list[Finding]:
        """Detect brute force (>=5 failed logins/source/60s) and SQLi attempts."""
        findings: list[Finding] = []
        failures: dict[str, list[tuple[datetime, str]]] = defaultdict(list)
        for line in lines:
            m = FAILED_LOGIN.match(line)
            if m:
                failures[m["ip"]].append((datetime.fromisoformat(m["ts"]), m["user"]))
        for ip, events in failures.items():
            events.sort()
            for i in range(len(events)):
                window = [e for e in events[i:] if e[0] - events[i][0] <= BRUTE_FORCE_WINDOW]
                if len(window) >= BRUTE_FORCE_THRESHOLD:
                    findings.append(self.make_finding(
                        "brute_force", f"SSH brute force from {ip}",
                        f"{len(window)} failed logins for {window[0][1]!r} within 60s", 7,
                        source_ip=ip, attempts=len(window)))
                    break
        sqli_seen: set[tuple[str, str]] = set()
        for line in lines:
            m = HTTP_LINE.match(line)
            if m and SQLI_PATTERN.search(m["path"]) and (m["ip"], m["path"]) not in sqli_seen:
                sqli_seen.add((m["ip"], m["path"]))
                findings.append(self.make_finding(
                    "sqli_attempt", f"SQL injection attempt from {m['ip']}",
                    f"Request {m['path']!r} matches SQLi signature (HTTP {m['status']})", 6,
                    source_ip=m["ip"], request=m["path"]))
        return findings

    def think(self, message: Message) -> dict[str, Any] | None:
        if message.type is MessageType.SCAN_REQUEST and message.payload.get("action") == "scan":
            return {"kind": "monitor"}
        if message.type is MessageType.ALERT and message.payload.get("event") == "SCAN_COMPLETE":
            return {"kind": "finish"}
        return None

    def act(self, plan: dict[str, Any]) -> None:
        if plan["kind"] == "finish":
            self.transition(AgentState.DONE)
            self.current_action = "done"
            self.log("Mission complete.")
            return
        self.transition(AgentState.SCANNING)
        self.current_action = "ingesting simulated logs"
        self.log("ingesting simulated auth + web logs")
        self.pause()
        lines = simulate_logs()
        self.log(f"{len(lines)} log lines collected")
        self.transition(AgentState.ANALYZING)
        self.current_action = "analyze_logs()"
        self.pause()
        findings = self.analyze_logs(lines)
        for f in findings:
            self.log(f"DETECTED {f.category}: {f.title}", "warn")
            self.send_message("analyst", MessageType.VULN_FOUND, {"finding": f.to_dict()}, f.severity)
        self.transition(AgentState.REPORTING)
        self.current_action = "reporting to commander"
        self.send_message("commander", MessageType.ALERT,
                          {"event": "AGENT_DONE", "agent": self.name, "count": len(findings)}, 1)
        self.transition(AgentState.WAITING)
        self.current_action = "waiting for commander"
