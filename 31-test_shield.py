"""Unit tests (stdlib unittest): python -m unittest discover -s tests -t ."""
import time
import unittest

from agents.base import BaseAgent
from agents.sentinel import Sentinel, simulate_logs
from core.bus import InMemoryBus
from core.commander import CorrelationEngine
from core.guard import UnauthorizedTargetError, is_allowed_target, require_authorized
from core.memory import MemorySystem
from core.models import AgentState, Finding, InvalidTransition, Message, MessageType
from core.session import ScanSession
from tools.port_scan import port_scan
from tools.sql_test import sql_test


class GuardTests(unittest.TestCase):
    def test_allowed(self):
        for t in ("localhost", "127.0.0.1", "http://127.0.0.1:8081", "10.1.2.3", "172.16.0.9", "192.168.1.1"):
            self.assertTrue(is_allowed_target(t), t)

    def test_refused(self):
        for t in ("8.8.8.8", "http://1.1.1.1", "172.32.0.1", "203.0.113.5"):
            self.assertFalse(is_allowed_target(t), t)

    def test_tools_refuse_public_hosts_before_any_network_io(self):
        with self.assertRaises(UnauthorizedTargetError):
            port_scan("8.8.8.8")
        with self.assertRaises(UnauthorizedTargetError):
            sql_test("http://8.8.8.8")

    def test_explicit_authorization_flag(self):
        self.assertEqual(require_authorized("8.8.8.8", authorized=True), "8.8.8.8")


class BusTests(unittest.TestCase):
    def test_direct_broadcast_history(self):
        bus = InMemoryBus()
        a, b = bus.subscribe("a"), bus.subscribe("b")
        bus.publish(Message("a", "b", MessageType.ALERT, {"x": 1}, 5))
        bus.publish(Message("c", "*", MessageType.ALERT, {}, 1))
        self.assertEqual(a.get(0.1).to_agent, "*")
        self.assertEqual(b.get(0.1).payload, {"x": 1})
        self.assertEqual(len(bus.history()), 2)

    def test_severity_validated(self):
        with self.assertRaises(ValueError):
            Message("a", "b", MessageType.ALERT, {}, 11)


class MemoryTests(unittest.TestCase):
    def test_reappeared(self):
        mem = MemorySystem(":memory:")
        f = Finding("s1", "h", "sqli", "t", "d", 9, "scout")
        self.assertFalse(mem.episodic.recall(f, "s1")["reappeared"])
        ep = mem.episodic.recall(f, "s2")
        self.assertTrue(ep["reappeared"])
        self.assertIn("REAPPEARED", ep["note"])


class CorrelationTests(unittest.TestCase):
    def test_merge_within_window(self):
        e = CorrelationEngine(300)
        now = time.time()
        self.assertIsNone(e.ingest(Finding("s", "h", "open_port", "p", "", 3, "scout", ts=now)))
        inc = e.ingest(Finding("s", "h", "brute_force", "b", "", 7, "sentinel", ts=now + 60))
        self.assertEqual(inc["severity"], 9)
        self.assertEqual({t["id"] for t in inc["mitre"]}, {"T1110", "T1046"})

    def test_no_merge_outside_window_or_other_target(self):
        e = CorrelationEngine(300)
        now = time.time()
        e.ingest(Finding("s", "h", "open_port", "p", "", 3, "scout", ts=now))
        self.assertIsNone(e.ingest(Finding("s", "h", "brute_force", "b", "", 7, "sentinel", ts=now + 400)))
        self.assertIsNone(e.ingest(Finding("s", "other", "brute_force", "b", "", 7, "sentinel", ts=now)))


class SentinelTests(unittest.TestCase):
    def test_detects_both_patterns(self):
        s = Sentinel(InMemoryBus(), MemorySystem(":memory:"), "x", "127.0.0.1")
        cats = [f.category for f in s.analyze_logs(simulate_logs())]
        self.assertEqual(cats.count("brute_force"), 1)
        self.assertEqual(cats.count("sqli_attempt"), 2)


class StateMachineTests(unittest.TestCase):
    def test_illegal_transition(self):
        s = Sentinel(InMemoryBus(), MemorySystem(":memory:"), "x", "127.0.0.1")
        with self.assertRaises(InvalidTransition):
            s.transition(AgentState.DONE)


class WatchdogTests(unittest.TestCase):
    def test_commander_restarts_stuck_agent(self):
        s = ScanSession("127.0.0.1", MemorySystem(":memory:"), step_delay=0, stuck_seconds=1.0)
        stalled = {"n": 0}
        orig = s.scout.port_scan

        def stall(target):
            stalled["n"] += 1
            if stalled["n"] == 1:
                time.sleep(4)  # simulate a hung tool the first time only
            return orig(target)

        s.scout.port_scan = stall
        s.start()
        deadline = time.time() + 20
        while s.commander.status not in ("completed", "failed") and time.time() < deadline:
            time.sleep(0.2)
        self.assertEqual(s.commander.status, "completed")
        self.assertGreaterEqual(s.scout.restarts, 1)


if __name__ == "__main__":
    unittest.main()
