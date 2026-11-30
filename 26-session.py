"""A scan session wires one bus, five agents and one memory system together."""
from __future__ import annotations

import time
import uuid
from typing import Any

from agents.analyst import Analyst
from agents.fixer import Fixer
from agents.scout import Scout
from agents.sentinel import Sentinel
from core.bus import create_bus
from core.commander import Commander
from core.guard import require_authorized
from core.memory import MemorySystem
from core.models import Message, MessageType


class ScanSession:
    """One scan: its own bus + agents. Many sessions share one MemorySystem."""

    def __init__(self, target: str, memory: MemorySystem, *, authorized: bool = False,
                 step_delay: float = 0.6, stuck_seconds: float = 30.0) -> None:
        require_authorized(target, authorized, "scan")  # fail fast, before any agent exists
        self.scan_id = uuid.uuid4().hex[:8]
        self.target = target
        self.created = time.time()
        self.bus = create_bus(self.scan_id)
        common = dict(authorized=authorized, step_delay=step_delay)
        args = (self.bus, memory, self.scan_id, target)
        self.scout = Scout(*args, **common)
        self.sentinel = Sentinel(*args, **common)
        self.analyst = Analyst(*args, **common)
        self.fixer = Fixer(*args, **common)
        self.commander = Commander(*args, stuck_seconds=stuck_seconds, **common)
        self.commander.register(self.scout, self.sentinel, self.analyst, self.fixer)
        self.agents = [self.scout, self.sentinel, self.analyst, self.fixer, self.commander]

    def start(self) -> None:
        """Start all agent threads, then hand the Commander its mission via the bus."""
        for a in self.agents:
            a.start()
        self.bus.publish(Message("api", "commander", MessageType.SCAN_REQUEST,
                                 {"action": "start", "scan_id": self.scan_id}, 1))

    def status(self) -> dict[str, Any]:
        c = self.commander
        incident = c.live_incident
        incidents = (c.report or {}).get("incidents") or ([incident] if incident else [])
        recent = [m.to_dict() for m in self.bus.history(limit=25)]
        return {
            "scan_id": self.scan_id, "target": self.target, "status": c.status,
            "elapsed_seconds": round((c.finished_at or time.time()) - self.created, 1),
            "agents": {a.name: a.snapshot() for a in self.agents},
            "incidents": incidents,
            "bus": {"messages": len(self.bus.history()), "recent": recent},
            "warnings": c.warnings,
        }
