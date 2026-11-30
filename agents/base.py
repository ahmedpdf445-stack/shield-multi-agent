"""BaseAgent: threaded agent with a strict state machine, talking only via the bus."""
from __future__ import annotations

import threading
import time
from abc import ABC, abstractmethod
from collections import deque
from typing import Any

from core.bus import MessageBus
from core.memory import MemorySystem
from core.models import (
    ALLOWED_TRANSITIONS, AgentState, Finding, InvalidTransition, Message, MessageType,
)


class StaleAgentError(RuntimeError):
    """Raised inside a thread that the Commander already replaced by a restart."""


class AgentThread(threading.Thread):
    """Thread tagged with a generation number so a restarted agent can orphan the old one."""

    def __init__(self, generation: int, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.generation = generation


class BaseAgent(ABC):
    """Common agent loop: receive_message() -> think() -> act().

    Agents never hold a reference to each other. All communication is
    ``send_message()`` onto the bus and ``receive_message()`` from the agent's
    own inbox.
    """

    def __init__(
        self, name: str, role: str, bus: MessageBus, memory: MemorySystem,
        scan_id: str, target: str, *, authorized: bool = False, step_delay: float = 0.0,
    ) -> None:
        self.name, self.role = name, role
        self.bus, self.memory = bus, memory
        self.scan_id, self.target, self.authorized = scan_id, target, authorized
        self.step_delay = step_delay
        self._inbox = bus.subscribe(name)
        self.state = AgentState.IDLE
        self.state_since = time.monotonic()
        self.restarts = 0
        self.current_action = "idle"
        self.logs: deque[dict[str, Any]] = deque(maxlen=200)
        self._lock = threading.RLock()
        self._generation = 0
        self._current_msg: Message | None = None
        self._stop_event = threading.Event()
        self._thread: AgentThread | None = None

    # ---- logging & state -------------------------------------------------
    def log(self, msg: str, level: str = "info") -> None:
        """Append to the agent's live log stream (shown on the dashboard)."""
        self.logs.append({"t": time.strftime("%H:%M:%S"), "level": level, "msg": msg})

    def transition(self, new: AgentState) -> None:
        """Move to ``new``; raises :class:`InvalidTransition` if the chain forbids it."""
        self._check_alive()
        with self._lock:
            if new == self.state:
                return
            if new not in ALLOWED_TRANSITIONS[self.state]:
                raise InvalidTransition(f"{self.name}: {self.state.value} -> {new.value} not allowed")
            self.log(f"state {self.state.value} -> {new.value}", "state")
            self.state, self.state_since = new, time.monotonic()

    def seconds_in_state(self) -> float:
        return time.monotonic() - self.state_since

    def pause(self) -> None:
        """Pacing delay so the dashboard can show each step live."""
        if self.step_delay:
            time.sleep(self.step_delay)
        self._check_alive()

    # ---- bus I/O ---------------------------------------------------------
    def send_message(self, to: str, mtype: MessageType, payload: dict[str, Any], severity: int = 1) -> Message:
        """Publish a message on the bus (never calls another agent directly)."""
        self._check_alive()
        payload = {**payload, "scan_id": self.scan_id}
        return self.bus.publish(Message(self.name, to, mtype, payload, severity))

    def receive_message(self, timeout: float = 0.2) -> Message | None:
        """Pop the next message from this agent's inbox (None on timeout)."""
        return self._inbox.get(timeout)

    def make_finding(self, category: str, title: str, detail: str, severity: int, **evidence: Any) -> Finding:
        return Finding(
            scan_id=self.scan_id, target=self.host, category=category, title=title, detail=detail,
            severity=severity, source=self.name, evidence=evidence, ts=time.time(),
        )

    @property
    def host(self) -> str:
        from core.guard import extract_host
        return extract_host(self.target)

    # ---- the agent loop --------------------------------------------------
    @abstractmethod
    def think(self, message: Message) -> dict[str, Any] | None:
        """Decide what to do about ``message``. Return a plan for act(), or None to ignore."""

    @abstractmethod
    def act(self, plan: dict[str, Any]) -> None:
        """Execute the plan: call tools, change state, send messages."""

    def run(self) -> None:
        """Main loop. Exits when stopped or when this thread has been superseded."""
        while not self._stop_event.is_set() and self._is_current():
            msg = self.receive_message(timeout=0.2)
            if msg is None:
                continue
            self._current_msg = msg
            try:
                plan = self.think(msg)
                if plan is not None:
                    self.act(plan)
            except StaleAgentError:
                return
            except Exception as exc:  # report, never die silently
                self.log(f"ERROR: {type(exc).__name__}: {exc}", "error")
                try:
                    self.send_message("commander", MessageType.ALERT,
                                      {"event": "AGENT_ERROR", "agent": self.name, "error": str(exc)}, 6)
                except StaleAgentError:
                    return
            finally:
                if self._is_current():
                    self._current_msg = None

    # ---- lifecycle (used by the Commander) --------------------------------
    def _is_current(self) -> bool:
        t = threading.current_thread()
        return not isinstance(t, AgentThread) or t.generation == self._generation

    def _check_alive(self) -> None:
        if not self._is_current():
            raise StaleAgentError(self.name)

    def start(self) -> None:
        with self._lock:
            self._generation += 1
            self._thread = AgentThread(self._generation, target=self.run, name=f"agent-{self.name}", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()

    def restart(self, reason: str) -> None:
        """Reset to IDLE, re-deliver the in-flight message, and spawn a fresh thread."""
        with self._lock:
            self.restarts += 1
            self.log(f"RESTARTED by commander: {reason}", "warn")
            msg, self._current_msg = self._current_msg, None
            self._generation += 1  # orphans the old (possibly hung) thread
            self.state, self.state_since = AgentState.IDLE, time.monotonic()
            self.current_action = "restarted"
            if msg is not None:
                self._inbox.queue.put(msg)
            self._thread = AgentThread(self._generation, target=self.run, name=f"agent-{self.name}", daemon=True)
            self._thread.start()

    def snapshot(self) -> dict[str, Any]:
        """Serializable view for the status endpoint."""
        return {
            "name": self.name, "role": self.role, "state": self.state.value,
            "seconds_in_state": round(self.seconds_in_state(), 1), "restarts": self.restarts,
            "current_action": self.current_action, "logs": list(self.logs)[-40:],
        }
