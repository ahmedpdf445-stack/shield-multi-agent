"""Shared data models: message envelope, agent state machine, findings."""
from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class AgentState(str, Enum):
    """Lifecycle states every agent moves through."""

    IDLE = "IDLE"
    SCANNING = "SCANNING"
    ANALYZING = "ANALYZING"
    REPORTING = "REPORTING"
    WAITING = "WAITING"
    DONE = "DONE"


# IDLE -> SCANNING -> ANALYZING -> REPORTING -> WAITING -> DONE
# WAITING may loop back to SCANNING (re-engagement). Any state may be forced to
# IDLE, but only by the Commander's restart path (see BaseAgent.restart).
ALLOWED_TRANSITIONS: dict[AgentState, set[AgentState]] = {
    AgentState.IDLE: {AgentState.SCANNING},
    AgentState.SCANNING: {AgentState.ANALYZING},
    AgentState.ANALYZING: {AgentState.REPORTING},
    AgentState.REPORTING: {AgentState.WAITING, AgentState.DONE},
    AgentState.WAITING: {AgentState.SCANNING, AgentState.DONE},
    AgentState.DONE: set(),
}


class InvalidTransition(RuntimeError):
    """Raised when an agent tries to make an illegal state change."""


class MessageType(str, Enum):
    """The four message types allowed on the bus."""

    VULN_FOUND = "VULN_FOUND"
    SCAN_REQUEST = "SCAN_REQUEST"
    ANALYSIS_DONE = "ANALYSIS_DONE"
    ALERT = "ALERT"


@dataclass(frozen=True)
class Message:
    """Bus message: {id, timestamp, from_agent, to_agent, type, payload, severity}."""

    from_agent: str
    to_agent: str
    type: MessageType
    payload: dict[str, Any] = field(default_factory=dict)
    severity: int = 1
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def __post_init__(self) -> None:
        object.__setattr__(self, "type", MessageType(self.type))
        if not isinstance(self.severity, int) or not 1 <= self.severity <= 10:
            raise ValueError(f"severity must be an int in 1..10, got {self.severity!r}")
        if not self.from_agent or not self.to_agent:
            raise ValueError("from_agent and to_agent are required")

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe representation."""
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "from_agent": self.from_agent,
            "to_agent": self.to_agent,
            "type": self.type.value,
            "payload": self.payload,
            "severity": self.severity,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Message":
        """Rebuild a message from :meth:`to_dict` output (used by the Redis bus)."""
        return cls(**data)


@dataclass
class Finding:
    """One security observation produced by Scout or Sentinel."""

    scan_id: str
    target: str  # normalized host, the correlation key
    category: str
    title: str
    detail: str
    severity: int
    source: str
    evidence: dict[str, Any] = field(default_factory=dict)
    ts: float = 0.0  # epoch seconds, used by the correlation window
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:10])
    # Filled in by the Analyst:
    exploitability: float = 0.0
    exposure: float = 0.0
    risk: int = 0
    mitre: dict[str, str] = field(default_factory=dict)
    memory: dict[str, Any] = field(default_factory=dict)
    fix: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        return cls(**data)
