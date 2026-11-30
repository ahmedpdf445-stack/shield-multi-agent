"""Analyst: scores findings (severity x exploitability x exposure) and maps to MITRE."""
from __future__ import annotations

from typing import Any

from agents.base import BaseAgent
from core.memory import fingerprint
from core.mitre import map_category
from core.models import AgentState, Finding, Message, MessageType

# Multipliers in 0.6..1.0 so a "low" factor reduces risk without zeroing it.
EXPLOITABILITY = {"sqli": 1.0, "secret_file": 0.95, "brute_force": 0.9, "hidden_file": 0.85,
                  "sqli_attempt": 0.8, "missing_header": 0.7, "open_port": 0.6, "subdomain": 0.6}
EXPOSURE = {"sqli": 1.0, "secret_file": 1.0, "hidden_file": 1.0, "missing_header": 1.0,
            "brute_force": 0.9, "sqli_attempt": 0.9, "open_port": 0.8, "subdomain": 0.8}


def risk_score(severity: int, exploitability: float, exposure: float) -> int:
    """risk = round(severity * exploitability * exposure), clamped to 1..10."""
    return max(1, min(10, round(severity * exploitability * exposure)))


class Analyst(BaseAgent):
    """Collects VULN_FOUND messages; on request scores, ranks and hands off to the Fixer."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__("analyst", "Risk scoring + MITRE mapping", *args, **kwargs)
        self._findings: dict[str, Finding] = {}

    def think(self, message: Message) -> dict[str, Any] | None:
        if message.type is MessageType.VULN_FOUND:
            return {"kind": "ingest", "finding": Finding.from_dict(message.payload["finding"])}
        if message.type is MessageType.SCAN_REQUEST and message.payload.get("action") == "analyze":
            return {"kind": "analyze", "incidents": message.payload.get("incidents", [])}
        if message.type is MessageType.ALERT and message.payload.get("event") == "SCAN_COMPLETE":
            return {"kind": "finish"}
        return None

    def act(self, plan: dict[str, Any]) -> None:
        kind = plan["kind"]
        if kind == "ingest":
            if self.state is AgentState.IDLE:
                self.transition(AgentState.SCANNING)
            f: Finding = plan["finding"]
            self._findings.setdefault(fingerprint(f), f)  # restart-safe dedupe
            self.current_action = f"ingesting {f.category}"
            self.log(f"received {f.category} from {f.source}: {f.title}")
        elif kind == "analyze":
            self._analyze(plan["incidents"])
        elif kind == "finish":
            self.transition(AgentState.DONE)
            self.current_action = "done"
            self.log("Mission complete.")

    def _analyze(self, incidents: list[dict[str, Any]]) -> None:
        if self.state is AgentState.IDLE:
            self.transition(AgentState.SCANNING)
        self.transition(AgentState.ANALYZING)
        self.current_action = "scoring findings"
        scored: list[Finding] = []
        for f in self._findings.values():
            self.pause()
            f.exploitability = EXPLOITABILITY.get(f.category, 0.7)
            f.exposure = EXPOSURE.get(f.category, 0.8)
            f.risk = risk_score(f.severity, f.exploitability, f.exposure)
            f.mitre = map_category(f.category)
            f.memory = self.memory.episodic.recall(f, self.scan_id)
            self.memory.short.append(self.scan_id, "findings", f.id)
            tag = " [REAPPEARED]" if f.memory["reappeared"] else ""
            self.log(f"{f.title}: risk {f.risk}/10 -> {f.mitre['id']} {f.mitre['name']}{tag}")
            scored.append(f)
        scored.sort(key=lambda x: x.risk, reverse=True)
        self.transition(AgentState.REPORTING)
        self.current_action = "sending scored findings to fixer"
        self.send_message("fixer", MessageType.ANALYSIS_DONE,
                          {"findings": [f.to_dict() for f in scored], "incidents": incidents},
                          max((f.risk for f in scored), default=1))
        self.transition(AgentState.WAITING)
        self.current_action = "waiting for commander"
