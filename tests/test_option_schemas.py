"""Tests for per-capability option allowlists / coercion (T2).

These close the argument-injection / tool-abuse vector: LLM-authored options
(fed attacker-controllable finding text) must never reach argv unvalidated.
"""
from __future__ import annotations

import asyncio
import unittest

import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from redops.core.event_bus import EventBus
from redops.core.events import OPTION_SANITIZED, Event
from redops.core.execution_engine import ExecutionEngine
from redops.core.memory_manager import MemoryManager
from redops.core.option_schemas import (
    clean_int_range, clean_nmap_scripts, clean_nmap_timing, clean_url_path,
    clean_wordlist, sanitize_options,
)
from redops.core.planner import Task
from redops.core.plugin_registry import PluginRegistry
from redops.core.policy import PolicyEngine
from redops.core.scope_gate import ScopeDefinition, ScopeGate


class _Runbook:
    def __init__(self, opsec_level="NORMAL"):
        self.opsec_level = opsec_level


class TestNmapScripts(unittest.TestCase):
    def test_argv_injection_dropped(self):
        cleaned, notes = clean_nmap_scripts("; rm -rf /", "NORMAL")
        self.assertEqual(cleaned, "")
        self.assertTrue(notes)

    def test_shell_metachars_dropped(self):
        cleaned, _ = clean_nmap_scripts("http-title,$(whoami),`id`", "NORMAL")
        self.assertEqual(cleaned, "http-title")

    def test_destructive_script_dropped(self):
        # http-fetch writes files; *-brute is destructive.
        cleaned, _ = clean_nmap_scripts("http-fetch,ssh-brute,http-title", "NORMAL")
        self.assertEqual(cleaned, "http-title")

    def test_safe_scripts_kept(self):
        cleaned, notes = clean_nmap_scripts("http-title,ssl-cert,mysql-info", "NORMAL")
        self.assertEqual(cleaned, "http-title,ssl-cert,mysql-info")
        self.assertEqual(notes, [])

    def test_wildcard_family_kept(self):
        cleaned, _ = clean_nmap_scripts("http-*,smb2-*", "NORMAL")
        self.assertEqual(cleaned, "http-*,smb2-*")

    def test_non_allowlisted_dropped(self):
        cleaned, _ = clean_nmap_scripts("supermicro-ipmi-conf", "NORMAL")
        self.assertEqual(cleaned, "")

    def test_intrusive_gated_by_opsec(self):
        self.assertEqual(clean_nmap_scripts("vuln", "CAUTIOUS")[0], "")
        self.assertEqual(clean_nmap_scripts("vuln", "NORMAL")[0], "vuln")


class TestNmapTiming(unittest.TestCase):
    def test_clamped_to_opsec_ceiling(self):
        self.assertEqual(clean_nmap_timing("T5", "CAUTIOUS")[0], "T2")

    def test_within_ceiling_unchanged(self):
        self.assertEqual(clean_nmap_timing("T2", "NORMAL")[0], "T2")

    def test_default_is_ceiling(self):
        self.assertEqual(clean_nmap_timing(None, "SILENT")[0], "T1")


class TestWordlist(unittest.TestCase):
    def test_outside_allowed_dir_dropped(self):
        wl, notes = clean_wordlist("/etc/shadow")
        self.assertIsNone(wl)
        self.assertTrue(notes)

    def test_traversal_dropped(self):
        self.assertIsNone(clean_wordlist("/usr/share/../../etc/passwd")[0])

    def test_nonexistent_dropped(self):
        self.assertIsNone(clean_wordlist("/usr/share/definitely-not-here.txt")[0])


class TestSqlmapOptions(unittest.TestCase):
    def test_path_traversal_coerced(self):
        self.assertEqual(clean_url_path("../../etc/passwd")[0], "/")

    def test_path_with_space_coerced(self):
        self.assertEqual(clean_url_path("/a b")[0], "/")

    def test_valid_path_kept(self):
        self.assertEqual(clean_url_path("/login.php")[0], "/login.php")

    def test_level_risk_clamped(self):
        self.assertEqual(clean_int_range(99, 1, 5, 1)[0], 5)
        self.assertEqual(clean_int_range(0, 1, 3, 1)[0], 1)
        self.assertEqual(clean_int_range("garbage", 1, 5, 1)[0], 1)


class TestSanitizeOptionsIntegration(unittest.TestCase):
    def test_port_scan_options_sanitized_in_place(self):
        opts = {"scripts": "http-title,ssh-brute,; evil", "timing": "T5"}
        notes = sanitize_options("port_scan", opts, "CAUTIOUS")
        self.assertEqual(opts["scripts"], "http-title")
        self.assertEqual(opts["timing"], "T2")
        self.assertTrue(notes)

    def test_non_http_urls_dropped(self):
        opts = {"urls": ["http://x/", "file:///etc/passwd", "gopher://x"]}
        sanitize_options("web_param_discovery", opts, "NORMAL")
        self.assertEqual(opts["urls"], ["http://x/"])


class TestPolicyEngineSanitizes(unittest.TestCase):
    def test_evaluate_sanitizes_and_reports_notes(self):
        policy = PolicyEngine(
            scope_gate=ScopeGate(ScopeDefinition(domains=["x.com"]), enforce_ports=False),
            runbook=_Runbook("NORMAL"),
        )
        task = Task(capability="port_scan", target="x.com", phase="scanning",
                    options={"scripts": "$(id),http-title"})
        decision = policy.evaluate(task, "eng-1")
        self.assertTrue(decision.allowed)
        self.assertEqual(task.options["scripts"], "http-title")
        self.assertTrue(decision.notes)


class TestEngineEmitsSanitizedEvent(unittest.TestCase):
    def test_option_sanitized_event_published(self):
        EventBus.reset()
        bus = EventBus.get_instance()
        events = []
        bus.subscribe(OPTION_SANITIZED, lambda e: events.append(e))
        registry = PluginRegistry()  # no adapter -> capability_unavailable, but policy runs first
        engine = ExecutionEngine(
            ScopeGate(ScopeDefinition(domains=["x.com"]), enforce_ports=False),
            registry, bus, runbook=_Runbook("NORMAL"),
            memory_manager=MemoryManager(":memory:"),
        )
        task = Task(capability="port_scan", target="x.com", phase="scanning",
                    engagement_id="eng-1", options={"scripts": "; evil", "timing": "T5"})
        asyncio.run(engine.execute_task(task))
        self.assertEqual(len(events), 1)
        self.assertIn("notes", events[0].payload)


if __name__ == "__main__":
    unittest.main(verbosity=2)
