"""The TUI bridge's adapter-pin and session-cookie fields (New Engagement form):
m_adapters() lists what can be pinned, m_plan()/m_start() validate and apply it,
and the plan digest covers both so a confirmed plan matches what actually runs."""
from __future__ import annotations

import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import redops.adapters.registry  # noqa: F401 - populates the global PluginRegistry
from redops.config.settings import Settings
from redops.core import engagement_overrides as O
from redops.core.plugin_registry import PluginRegistry
from redops.tui import bridge as B

# The global PluginRegistry is a process-wide singleton; another test module's real
# ToolDiscovery run can mark a binary genuinely missing from this machine (e.g. rustscan)
# as not installed, which would otherwise leak into these tests depending on run order.
# Force the known state for the handful of tools these tests assert about, and restore it.
_PINNED_TOOLS = ("rustscan", "naabu")


def _settings(d: str) -> Settings:
    s = Settings(database_path=f"{d}/e.sqlite3", operator_log_path=f"{d}/op.jsonl", reports_dir=f"{d}/engagements")
    s.memory.sqlite_path = f"{d}/k.db"
    return s


class BridgeCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = self.tmp.name
        self.scope = Path(self.d) / "scope.yaml"
        self.scope.write_text("domains: [app.test]\nallowed_ports: [80, 443]\n")
        for target in ("redops.tui.bridge._settings", "redops.config.get_settings", "redops.runtime.get_settings",
                       "redops.main.get_settings"):
            p = mock.patch(target, return_value=_settings(self.d))
            p.start()
            self.addCleanup(p.stop)
        registry = PluginRegistry.get_instance()
        previous = {t: registry.get_metadata(t).installed for t in _PINNED_TOOLS if registry.get_metadata(t)}
        for t in _PINNED_TOOLS:
            registry.set_installed(t, True)
        self.addCleanup(lambda: [registry.set_installed(t, v) for t, v in previous.items()])
        self.pushes: list[dict] = []
        self.finished = threading.Event()

        def write(obj):
            self.pushes.append(obj)
            if obj.get("push") == "run_finished":
                self.finished.set()
        self.bridge = B.Bridge(write, run_fn=self.run_fn)
        self.release = threading.Event()
        self.started = threading.Event()

    def run_fn(self, **kw):
        self.started.set()
        self.release.wait(10)
        return {"status": "complete", "total_findings": 0, "duration_seconds": 0.1, "incomplete_runs": []}

    def plan(self, **kw):
        return self.bridge.m_plan(target="app.test", scope=str(self.scope), **kw)

    def start(self, **kw):
        p = self.plan(**kw)
        eid = self.bridge.m_start(p["digest"], confirmed=True)["engagement_id"]
        self.assertTrue(self.started.wait(10))
        self.addCleanup(self.finish)
        return p, eid

    def finish(self):
        self.release.set()
        self.finished.wait(10)


class TestAdapters(BridgeCase):
    def test_lists_only_capabilities_with_more_than_one_installed_adapter(self):
        out = self.bridge.m_adapters()["capabilities"]
        self.assertIn("port_scan", out)
        tools = {t["tool_id"]: t["default"] for t in out["port_scan"]}
        self.assertEqual(tools, {"rustscan": True, "naabu": False})
        # every capability with only one adapter (e.g. nvd_cve) must be absent
        self.assertNotIn("cve_correlation", out)


class TestToolPins(BridgeCase):
    def test_a_valid_pin_is_in_the_plan_and_changes_the_digest(self):
        bare = self.plan()
        pinned = self.plan(tool_pins=["port_scan=naabu"])
        self.assertEqual(pinned["plan"]["tool_pins"], {"port_scan": "naabu"})
        self.assertIn("adapter pin      : port_scan -> naabu", pinned["text"])
        self.assertNotEqual(bare["digest"], pinned["digest"])
        self.assertEqual(bare["plan"]["tool_pins"], {})

    def test_an_unknown_capability_is_refused(self):
        with self.assertRaisesRegex(ValueError, "unknown capability"):
            self.plan(tool_pins=["not_a_capability=naabu"])

    def test_an_uninstalled_tool_is_refused_with_the_choices(self):
        with self.assertRaisesRegex(ValueError, "choices: rustscan, naabu"):
            self.plan(tool_pins=["port_scan=ghost-tool"])

    def test_malformed_assignment_is_refused(self):
        with self.assertRaisesRegex(ValueError, "NAME=VALUE"):
            self.plan(tool_pins=["port_scan"])

    def test_start_applies_the_pin_and_the_run_clears_it_when_it_ends(self):
        _, eid = self.start(tool_pins=["port_scan=naabu"])
        self.assertEqual(O.get_tool_pins(eid), {"port_scan": "naabu"})
        self.assertEqual(self.bridge.runs[eid].tool_pins, {"port_scan": "naabu"})
        self.finish()
        self.assertEqual(O.get_tool_pins(eid), {})

    def test_no_pins_is_unaffected(self):
        p = self.plan()
        self.assertEqual(p["plan"]["tool_pins"], {})
        self.assertNotIn("adapter pin", p["text"])


class TestSeedCookie(BridgeCase):
    def test_a_seeded_cookie_is_flagged_but_never_shown_in_the_plan(self):
        p = self.plan(cookie="PHPSESSID=abc123")
        self.assertTrue(p["plan"]["cookie_seeded"])
        self.assertNotIn("abc123", p["text"])
        self.assertNotIn("abc123", str(p["plan"]))
        self.assertIn("session cookie   : seeded", p["text"])

    def test_no_cookie_is_unaffected(self):
        p = self.plan()
        self.assertFalse(p["plan"]["cookie_seeded"])
        self.assertNotIn("session cookie", p["text"])

    def test_cookie_changes_the_digest(self):
        bare = self.plan()
        seeded = self.plan(cookie="PHPSESSID=abc123")
        self.assertNotEqual(bare["digest"], seeded["digest"])

    def test_start_applies_the_cookie_and_the_run_clears_it_when_it_ends(self):
        _, eid = self.start(cookie="PHPSESSID=abc123")
        self.assertEqual(O.get_seed_cookie(eid), "PHPSESSID=abc123")
        self.assertTrue(self.bridge.runs[eid].cookie_seeded)
        self.finish()
        self.assertIsNone(O.get_seed_cookie(eid))


if __name__ == "__main__":
    unittest.main()
