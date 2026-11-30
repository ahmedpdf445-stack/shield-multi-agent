"""Commander: orchestrator, watchdog, correlation engine and report builder."""
from __future__ import annotations

import threading
import time
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from agents.base import BaseAgent
from core.mitre import map_category
from core.models import AgentState, Finding, Message, MessageType

ACTIVE_STATES = (AgentState.SCANNING, AgentState.ANALYZING, AgentState.REPORTING)
MAX_RESTARTS = 3


class CorrelationEngine:
    """Merge Scout's open port(s) + Sentinel's brute force on one target into ONE incident.

    Rule: same target host, findings less than ``window`` seconds apart (default 5 min)
    -> a single correlated incident with severity raised by 2 (capped at 10).
    """

    def __init__(self, window: float = 300.0) -> None:
        self.window = window
        self._by_host: dict[str, list[Finding]] = {}
        self._lock = threading.Lock()

    def ingest(self, f: Finding) -> dict[str, Any] | None:
        """Add a finding; return the (new or updated) merged incident, if any."""
        with self._lock:
            self._by_host.setdefault(f.target, []).append(f)
            return self._merged(f.target)

    def _merged(self, host: str) -> dict[str, Any] | None:
        items = self._by_host.get(host, [])
        ports = [f for f in items if f.category == "open_port"]
        brutes = [f for f in items if f.category == "brute_force"]
        pairs_ok = any(abs(p.ts - b.ts) <= self.window for p in ports for b in brutes)
        if not pairs_ok:
            return None
        members = [p for p in ports if any(abs(p.ts - b.ts) <= self.window for b in brutes)] + brutes
        sev = min(10, max(m.severity for m in members) + 2)
        return {
            "id": f"INC-{sum(map(ord, host)) % 9000 + 1000}", "target": host, "correlated": True,
            "title": f"Correlated: exposed service + brute force against {host}",
            "severity": sev, "window_seconds": int(self.window),
            "mitre": [map_category("brute_force"), map_category("open_port")],
            "finding_ids": [m.id for m in members],
            "summary": f"{len(ports)} open port(s) found by scout and a brute-force pattern seen by sentinel "
                       f"on {host} inside a {int(self.window // 60)}-minute window. Merged into one incident.",
        }

    def merged_incident(self, host: str) -> dict[str, Any] | None:
        with self._lock:
            return self._merged(host)


class Commander(BaseAgent):
    """Tracks every agent's state machine, restarts stuck agents, correlates, reports."""

    def __init__(self, *args: Any, stuck_seconds: float = 30.0, scan_timeout: float = 180.0,
                 correlation_window: float = 300.0, **kwargs: Any) -> None:
        super().__init__("commander", "Orchestrator: state machine, correlation, MITRE", *args, **kwargs)
        self.stuck_seconds = stuck_seconds
        self.scan_timeout = scan_timeout
        self.engine = CorrelationEngine(correlation_window)
        self.agents: dict[str, BaseAgent] = {}
        self.status = "pending"  # pending | running | completed | failed
        self.report: dict[str, Any] | None = None
        self.live_incident: dict[str, Any] | None = None
        self.warnings: list[str] = []
        self.started_at = 0.0
        self.finished_at = 0.0
        self._done_agents: set[str] = set()
        self._raw: list[Finding] = []
        self._raw_lock = threading.Lock()
        self._watchdog: threading.Thread | None = None
        self.bus.subscribe_all(self._observe)

    def register(self, *agents: BaseAgent) -> None:
        """Give the Commander authority to supervise these agents (state + restart only)."""
        for a in agents:
            self.agents[a.name] = a

    # ---- bus tap: telemetry + real-time correlation ------------------------
    def _observe(self, msg: Message) -> None:
        if msg.type is not MessageType.VULN_FOUND:
            return
        f = Finding.from_dict(msg.payload["finding"])
        with self._raw_lock:
            self._raw.append(f)
        incident = self.engine.ingest(f)
        if incident and (self.live_incident is None or set(incident["finding_ids"]) != set(self.live_incident["finding_ids"])):
            self.live_incident = incident
            self.log(f"CORRELATION: {incident['title']} -> severity {incident['severity']} "
                     f"({incident['mitre'][0]['id']} + {incident['mitre'][1]['id']})", "warn")
            self.bus.publish(Message("commander", "*", MessageType.ALERT,
                                     {"event": "CORRELATED_INCIDENT", "incident": incident, "scan_id": self.scan_id},
                                     incident["severity"]))

    # ---- lifecycle -----------------------------------------------------------
    def start(self) -> None:
        super().start()
        self.started_at = time.time()
        self._watchdog = threading.Thread(target=self._watch, name="commander-watchdog", daemon=True)
        self._watchdog.start()

    def _watch(self) -> None:
        """Restart any agent stuck in one active state longer than ``stuck_seconds``."""
        while self.status in ("pending", "running"):
            time.sleep(0.25)
            if self.status == "running" and time.time() - self.started_at > self.scan_timeout:
                self.fail(f"scan exceeded {self.scan_timeout}s timeout")
                return
            for agent in list(self.agents.values()):
                if agent.state in ACTIVE_STATES and agent.seconds_in_state() > self.stuck_seconds:
                    self.restart_agent(agent, f"stuck in {agent.state.value} for {agent.seconds_in_state():.0f}s")

    def restart_agent(self, agent: BaseAgent, reason: str) -> None:
        if agent.restarts >= MAX_RESTARTS:
            self.fail(f"{agent.name} exceeded {MAX_RESTARTS} restarts ({reason})")
            return
        self.log(f"WATCHDOG: restarting {agent.name} ({reason})", "warn")
        self.warnings.append(f"{agent.name} restarted: {reason}")
        agent.restart(reason)
        self.bus.publish(Message("commander", "*", MessageType.ALERT,
                                 {"event": "AGENT_RESTARTED", "agent": agent.name, "reason": reason,
                                  "scan_id": self.scan_id}, 5))

    def fail(self, reason: str) -> None:
        if self.status in ("completed", "failed"):
            return
        self.status, self.finished_at = "failed", time.time()
        self.warnings.append(reason)
        self.log(f"SCAN FAILED: {reason}", "error")
        for a in self.agents.values():
            a.stop()
        self.stop()

    # ---- agent loop -------------------------------------------------------------
    def think(self, message: Message) -> dict[str, Any] | None:
        p = message.payload
        if message.type is MessageType.SCAN_REQUEST and p.get("action") == "start":
            return {"kind": "dispatch"}
        if message.type is MessageType.ALERT:
            event = p.get("event")
            if event == "AGENT_DONE":
                return {"kind": "agent_done", "agent": p["agent"]}
            if event == "AGENT_ERROR":
                return {"kind": "agent_error", "agent": p["agent"], "error": p["error"]}
            if event == "GUARD_BLOCKED":
                return {"kind": "guard", "error": p["error"]}
        if message.type is MessageType.ANALYSIS_DONE and message.from_agent == "fixer":
            return {"kind": "finalize", "payload": p}
        return None

    def act(self, plan: dict[str, Any]) -> None:
        kind = plan["kind"]
        if kind == "dispatch":
            self.status = "running"
            self.transition(AgentState.SCANNING)
            self.current_action = f"dispatching scan of {self.host}"
            self.log(f"scan {self.scan_id} target={self.host}: tasking scout + sentinel")
            for name in ("scout", "sentinel"):
                self.send_message(name, MessageType.SCAN_REQUEST, {"action": "scan", "target": self.target}, 3)
            self.current_action = "collecting scout + sentinel results"
        elif kind == "agent_done":
            self._done_agents.add(plan["agent"])
            self.log(f"{plan['agent']} reported done")
            if {"scout", "sentinel"} <= self._done_agents and self.state is AgentState.SCANNING:
                self.transition(AgentState.ANALYZING)
                self.current_action = "correlating + waiting for analyst/fixer"
                incidents = [self.live_incident] if self.live_incident else []
                self.send_message("analyst", MessageType.SCAN_REQUEST, {"action": "analyze", "incidents": incidents}, 3)
        elif kind == "guard":
            self.warnings.append(plan["error"])
            self.log(f"guard refused target: {plan['error']}", "error")
        elif kind == "agent_error":
            agent = self.agents.get(plan["agent"])
            self.log(f"{plan['agent']} errored: {plan['error']}", "error")
            if agent is not None:
                self.restart_agent(agent, f"error: {plan['error']}")
        elif kind == "finalize":
            self._finalize(plan["payload"])

    def _agent_summary(self) -> dict[str, Any]:
        everyone = {**self.agents, self.name: self}
        return {n: {"state": a.state.value, "restarts": a.restarts} for n, a in everyone.items()}

    # ---- reporting -----------------------------------------------------------------
    def _finalize(self, payload: dict[str, Any]) -> None:
        self.transition(AgentState.REPORTING)
        self.current_action = "building final report"
        self.log("aggregating all agent output into final report")
        self.pause()
        findings = [Finding.from_dict(d) for d in payload["findings"]]
        merged = self.engine.merged_incident(self.host)
        merged_ids = set(merged["finding_ids"]) if merged else set()
        incidents: list[dict[str, Any]] = []
        by_fp_id = {f.id: f for f in findings}
        if merged:
            ids = [i for i in merged["finding_ids"] if i in by_fp_id] or merged["finding_ids"]
            incidents.append({**merged, "finding_ids": ids,
                              "max_risk": max((by_fp_id[i].risk for i in ids if i in by_fp_id), default=0)})
        for n, f in enumerate((f for f in findings if f.id not in merged_ids), 1):
            incidents.append({
                "id": f"INC-{f.id[:4].upper()}", "target": f.target, "correlated": False, "title": f.title,
                "severity": f.severity, "mitre": [f.mitre], "finding_ids": [f.id], "max_risk": f.risk,
                "summary": f.detail, "window_seconds": 0,
            })
        incidents.sort(key=lambda i: (i["severity"], i["max_risk"]), reverse=True)
        mitre_counts = Counter((f.mitre["id"], f.mitre["name"], f.mitre["tactic"]) for f in findings)
        msgs = self.bus.history()
        self.finished_at = time.time()
        self.report = {
            "scan_id": self.scan_id, "target": self.target, "status": "completed",
            "started_at": datetime.fromtimestamp(self.started_at, timezone.utc).isoformat(timespec="seconds"),
            "finished_at": datetime.fromtimestamp(self.finished_at, timezone.utc).isoformat(timespec="seconds"),
            "duration_seconds": round(self.finished_at - self.started_at, 1),
            "summary": {
                "vulnerabilities": len(findings), "incidents": len(incidents),
                "correlated_incidents": sum(1 for i in incidents if i["correlated"]),
                "max_risk": max((f.risk for f in findings), default=0),
                "reappeared": sum(1 for f in findings if f.memory.get("reappeared")),
            },
            "incidents": incidents,
            "vulnerabilities": [f.to_dict() for f in findings],
            "mitre_coverage": [{"id": i, "name": n, "tactic": t, "count": c} for (i, n, t), c in mitre_counts.most_common()],
            "agents": self._agent_summary(),
            "bus": {"messages": len(msgs), "by_type": dict(Counter(m.type.value for m in msgs))},
            "warnings": self.warnings,
            "markdown_report": payload["markdown"],
        }
        self.transition(AgentState.WAITING)
        self.current_action = "broadcasting SCAN_COMPLETE"
        self.send_message("*", MessageType.ALERT, {"event": "SCAN_COMPLETE"}, 1)
        deadline = time.time() + 5
        while time.time() < deadline and any(a.state is not AgentState.DONE for a in self.agents.values()):
            time.sleep(0.1)
        self.transition(AgentState.DONE)
        self.current_action = "done"
        self.log(f"scan complete: {len(findings)} vulnerabilities, {len(incidents)} incidents")
        self.report["agents"] = self._agent_summary()
        self.status = "completed"
        for a in self.agents.values():
            a.stop()
        self.stop()
