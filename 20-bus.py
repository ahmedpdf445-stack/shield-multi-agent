"""Message bus: the only way agents talk to each other.

Two implementations share one interface:

* :class:`InMemoryBus` - thread-safe pub/sub with per-agent queues (default).
* :class:`RedisBus` - same semantics over Redis Pub/Sub (needs ``pip install redis``
  and ``SHIELD_BUS=redis``). It is a drop-in implementation of the same
  interface; the test suite and demo run against the in-memory bus.
"""
from __future__ import annotations

import json
import logging
import os
import queue
import threading
from abc import ABC, abstractmethod
from typing import Callable

from core.models import Message

log = logging.getLogger("shield.bus")

BROADCAST = "*"
Tap = Callable[[Message], None]


class Subscription:
    """An agent's inbox."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.queue: "queue.Queue[Message]" = queue.Queue()

    def get(self, timeout: float | None = None) -> Message | None:
        """Block up to ``timeout`` seconds; return None on timeout."""
        try:
            return self.queue.get(timeout=timeout)
        except queue.Empty:
            return None


class MessageBus(ABC):
    """Interface: publish(), subscribe(), history()."""

    @abstractmethod
    def publish(self, message: Message) -> Message: ...

    @abstractmethod
    def subscribe(self, name: str) -> Subscription: ...

    @abstractmethod
    def subscribe_all(self, tap: Tap) -> None: ...

    @abstractmethod
    def history(self, limit: int | None = None) -> list[Message]: ...


class InMemoryBus(MessageBus):
    """Thread-safe in-process bus with direct and broadcast ("*") delivery."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._subs: dict[str, Subscription] = {}
        self._taps: list[Tap] = []
        self._history: list[Message] = []

    def subscribe(self, name: str) -> Subscription:
        with self._lock:
            return self._subs.setdefault(name, Subscription(name))

    def subscribe_all(self, tap: Tap) -> None:
        """Register a read-only observer that sees every message (like XDR telemetry)."""
        with self._lock:
            self._taps.append(tap)

    def publish(self, message: Message) -> Message:
        with self._lock:
            self._history.append(message)
            if message.to_agent == BROADCAST:
                targets = [s for n, s in self._subs.items() if n != message.from_agent]
            else:
                target = self._subs.get(message.to_agent)
                targets = [target] if target else []
                if target is None:
                    log.warning("no subscriber %r for message %s", message.to_agent, message.id)
            taps = list(self._taps)
        for sub in targets:
            sub.queue.put(message)
        for tap in taps:
            try:
                tap(message)
            except Exception:  # a broken observer must never break delivery
                log.exception("bus tap failed")
        return message

    def history(self, limit: int | None = None) -> list[Message]:
        with self._lock:
            items = list(self._history)
        return items[-limit:] if limit else items


class RedisBus(MessageBus):
    """Redis Pub/Sub implementation of the same interface."""

    def __init__(self, scan_id: str, url: str | None = None) -> None:
        import redis  # imported lazily so the default install needs no Redis

        self._prefix = f"shield:{scan_id}"
        self._r = redis.Redis.from_url(url or os.getenv("REDIS_URL", "redis://localhost:6379/0"))
        self._subs: dict[str, Subscription] = {}
        self._taps: list[Tap] = []
        self._lock = threading.RLock()
        self._ps = self._r.pubsub(ignore_subscribe_messages=True)
        self._ps.psubscribe(**{f"{self._prefix}:*": self._on_message})
        self._thread = self._ps.run_in_thread(sleep_time=0.05, daemon=True)

    def _on_message(self, raw: dict) -> None:
        msg = Message.from_dict(json.loads(raw["data"]))
        with self._lock:
            if msg.to_agent == BROADCAST:
                targets = [s for n, s in self._subs.items() if n != msg.from_agent]
            else:
                targets = [self._subs[msg.to_agent]] if msg.to_agent in self._subs else []
            taps = list(self._taps)
        for sub in targets:
            sub.queue.put(msg)
        for tap in taps:
            tap(msg)

    def publish(self, message: Message) -> Message:
        data = json.dumps(message.to_dict())
        self._r.rpush(f"{self._prefix}:history", data)
        self._r.publish(f"{self._prefix}:{message.to_agent}", data)
        return message

    def subscribe(self, name: str) -> Subscription:
        with self._lock:
            return self._subs.setdefault(name, Subscription(name))

    def subscribe_all(self, tap: Tap) -> None:
        with self._lock:
            self._taps.append(tap)

    def history(self, limit: int | None = None) -> list[Message]:
        rows = self._r.lrange(f"{self._prefix}:history", -(limit or 0) if limit else 0, -1)
        return [Message.from_dict(json.loads(r)) for r in rows]


def create_bus(scan_id: str) -> MessageBus:
    """Factory: in-memory unless ``SHIELD_BUS=redis``."""
    if os.getenv("SHIELD_BUS", "memory").lower() == "redis":
        return RedisBus(scan_id)
    return InMemoryBus()
