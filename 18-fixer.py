"""Fixer: remediation advice per vulnerability plus a markdown report."""
from __future__ import annotations

from typing import Any

from agents.base import BaseAgent
from core.models import AgentState, Finding, Message, MessageType

FIXES: dict[str, dict[str, Any]] = {
    "sqli": {"summary": "Use parameterized queries; never concatenate user input into SQL.",
             "steps": ["Replace string-built queries with prepared statements / an ORM.",
                       "Validate and length-limit input server-side.",
                       "Return generic error pages; log DB errors server-side only.",
                       "Run the app's DB account with least privilege."]},
    "sqli_attempt": {"summary": "Block and monitor SQL injection traffic.",
                     "steps": ["Deploy a WAF rule set for SQLi signatures.",
                               "Rate-limit and alert on the offending source.",
                               "Confirm the targeted endpoint uses parameterized queries."]},
    "brute_force": {"summary": "Throttle logins and require stronger authentication.",
                    "steps": ["Enable account lockout / exponential backoff.",
                              "Require MFA or key-only SSH (PasswordAuthentication no).",
                              "Block the source with fail2ban or a firewall rule.",
                              "Review whether the account was compromised."]},
    "open_port": {"summary": "Close or restrict services that do not need to be reachable.",
                  "steps": ["Confirm the service is intended to be exposed.",
                            "Firewall it to required source ranges.",
                            "Keep the service patched."]},
    "missing_header": {"summary": "Add the missing HTTP security header.",
                       "steps": ["Set the header in the web server or app middleware.",
                                 "Start strict (e.g. CSP default-src 'self') and relax as needed."]},
    "secret_file": {"summary": "Remove the exposed secrets file and rotate every credential in it.",
                    "steps": ["Delete the file from the web root and block dotfiles in the server config.",
                              "Rotate all secrets it contained: treat them as compromised.",
                              "Keep secrets in a secret manager, not the deploy directory."]},
    "hidden_file": {"summary": "Remove or protect the exposed path.",
                    "steps": ["Delete files that are not meant to be public (.git, backups).",
                              "Restrict admin paths by IP / VPN and require authentication."]},
    "subdomain": {"summary": "Review and decommission forgotten subdomains.",
                  "steps": ["Inventory all DNS records.", "Remove records for unused hosts."]},
}
HEADER_FIXES = {
    "Content-Security-Policy": "Content-Security-Policy: default-src 'self'",
    "X-Frame-Options": "X-Frame-Options: DENY",
    "X-Content-Type-Options": "X-Content-Type-Options: nosniff",
    "Referrer-Policy": "Referrer-Policy: strict-origin-when-cross-origin",
    "Strict-Transport-Security": "Strict-Transport-Security: max-age=31536000; includeSubDomains",
}


class Fixer(BaseAgent):
    """Turns scored findings into remediation steps and a markdown report."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__("fixer", "Remediation + report writer", *args, **kwargs)

    def recommend(self, f: Finding) -> dict[str, Any]:
        """Fix recommendation for one vulnerability."""
        base = FIXES.get(f.category, {"summary": "Investigate and remediate.", "steps": ["Review manually."]})
        fix = {"summary": base["summary"], "steps": list(base["steps"])}
        header = f.evidence.get("header")
        if header in HEADER_FIXES:
            fix["steps"].insert(0, f"Add: `{HEADER_FIXES[header]}`")
        return fix

    def markdown_report(self, findings: list[Finding]) -> str:
        """Per-vulnerability markdown, highest risk first."""
        lines = [f"# SHIELD vulnerability report: {self.host}", "",
                 "| Risk | Vulnerability | MITRE | Memory |", "|---|---|---|---|"]
        for f in findings:
            mem = "REAPPEARED" if f.memory.get("reappeared") else "new"
            lines.append(f"| {f.risk}/10 | {f.title} | {f.mitre.get('id')} {f.mitre.get('name')} | {mem} |")
        lines.append("")
        for f in findings:
            lines += [f"## {f.title} (risk {f.risk}/10)", f"*{f.detail}*", "", f.fix["summary"], ""]
            lines += [f"{i}. {s}" for i, s in enumerate(f.fix["steps"], 1)] + [""]
        return "\n".join(lines)

    def think(self, message: Message) -> dict[str, Any] | None:
        if message.type is MessageType.ANALYSIS_DONE:
            return {"kind": "fix", "findings": [Finding.from_dict(d) for d in message.payload["findings"]],
                    "incidents": message.payload.get("incidents", [])}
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
        self.current_action = "loading remediation knowledge base"
        findings: list[Finding] = plan["findings"]
        self.log(f"received {len(findings)} scored finding(s)")
        self.pause()
        self.transition(AgentState.ANALYZING)
        for f in findings:
            self.current_action = f"fix for {f.category}"
            f.fix = self.recommend(f)
            self.log(f"fix drafted: {f.title}")
            self.pause()
        self.transition(AgentState.REPORTING)
        self.current_action = "writing markdown report"
        md = self.markdown_report(findings)
        self.send_message("commander", MessageType.ANALYSIS_DONE,
                          {"findings": [f.to_dict() for f in findings], "markdown": md,
                           "incidents": plan["incidents"]}, max((f.risk for f in findings), default=1))
        self.transition(AgentState.WAITING)
        self.current_action = "waiting for commander"
