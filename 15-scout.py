"""Scout: reconnaissance agent (ports, subdomains, headers, hidden files, SQLi probe)."""
from __future__ import annotations

from typing import Any

import requests

from agents.base import BaseAgent
from core.guard import UnauthorizedTargetError, extract_port
from core.models import AgentState, Finding, Message, MessageType
from tools.header_check import header_check
from tools.hidden_files import find_hidden_files
from tools.port_scan import port_scan
from tools.sql_test import sql_test
from tools.subdomains import get_subdomains

RISKY_PORT_SEVERITY = {23: 8, 3389: 7, 445: 7, 135: 6, 139: 6, 21: 6, 3306: 6, 5900: 6, 22: 4}


class Scout(BaseAgent):
    """Finds exposed surface and reports each finding as VULN_FOUND to the Analyst."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__("scout", "Recon: ports, headers, hidden files", *args, **kwargs)

    @property
    def base_url(self) -> str:
        return self.target if "://" in self.target else f"http://{self.target}"

    # ---- tools wrapped as agent methods ----------------------------------
    def port_scan(self, target: str) -> list[Finding]:
        extra = [p for p in [extract_port(target)] if p]
        out = []
        for r in port_scan(target, extra_ports=extra, authorized=self.authorized):
            sev = RISKY_PORT_SEVERITY.get(r["port"], 3)
            out.append(self.make_finding(
                "open_port", f"Open port {r['port']}/tcp ({r['service']})",
                f"TCP {r['port']} accepts connections on {self.host}", sev, port=r["port"], service=r["service"]))
        return out

    def get_subdomains(self, target: str) -> list[Finding]:
        return [self.make_finding("subdomain", f"Subdomain {s['subdomain']}", f"Resolves to {s['address']}", 2, **s)
                for s in get_subdomains(target, authorized=self.authorized)]

    def check_headers(self, target: str) -> list[Finding]:
        res = header_check(self.base_url, authorized=self.authorized)
        return [self.make_finding("missing_header", f"Missing header {m['header']}", m["why"], m["severity"],
                                  header=m["header"]) for m in res["missing"]]

    def find_hidden_files(self, target: str) -> list[Finding]:
        return [self.make_finding(f["category"], f"Exposed file {f['path']}", f["description"], f["severity"],
                                  path=f["path"], bytes=f["bytes"])
                for f in find_hidden_files(self.base_url, authorized=self.authorized)]

    def sql_injection_probe(self, target: str) -> list[Finding]:
        return [self.make_finding("sqli", f"SQL injection in {s['path']} (param {s['param']})",
                                  f"Database error leaked for payload {s['payload']!r}", 9, **s)
                for s in sql_test(self.base_url, authorized=self.authorized)]

    # ---- agent loop -------------------------------------------------------
    def think(self, message: Message) -> dict[str, Any] | None:
        if message.type is MessageType.SCAN_REQUEST and message.payload.get("action") == "scan":
            return {"kind": "scan"}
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
        collected: list[Finding] = []
        steps = [("port_scan", self.port_scan), ("get_subdomains", self.get_subdomains),
                 ("check_headers", self.check_headers), ("find_hidden_files", self.find_hidden_files),
                 ("sql_injection_probe", self.sql_injection_probe)]
        for name, fn in steps:
            self.current_action = f"{name}({self.host})"
            self.log(f"running {name}")
            self.pause()
            try:
                found = fn(self.target)
            except UnauthorizedTargetError as exc:
                self.log(f"BLOCKED by guard: {exc}", "error")
                self.send_message("commander", MessageType.ALERT, {"event": "GUARD_BLOCKED", "error": str(exc)}, 8)
                break
            except (requests.RequestException, OSError) as exc:
                self.log(f"{name} failed: {type(exc).__name__}", "warn")
                continue
            self.log(f"{name}: {len(found)} finding(s)")
            for f in found:
                collected.append(f)
                self.send_message("analyst", MessageType.VULN_FOUND, {"finding": f.to_dict()}, f.severity)
        self.transition(AgentState.ANALYZING)
        self.current_action = "triaging results"
        self.log(f"triage: {len(collected)} finding(s), max severity {max((f.severity for f in collected), default=0)}")
        self.pause()
        self.transition(AgentState.REPORTING)
        self.current_action = "reporting to commander"
        self.send_message("commander", MessageType.ALERT, {"event": "AGENT_DONE", "agent": self.name,
                                                           "count": len(collected)}, 1)
        self.transition(AgentState.WAITING)
        self.current_action = "waiting for commander"
