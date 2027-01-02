"""The TUI bridge's no-LLM switch (New Engagement form): m_plan()/m_start() mirror the
CLI's ``--no-llm`` (``redops.main._apply_no_llm``) by setting REDOPS_LLM_ENABLED for this
process, the plan digest covers it, and the env var is restored once a later plan turns
the model back on (this process serves more than one run)."""
from __future__ import annotations

import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from redops.config import get_settings
from redops.config.settings import Settings
from redops.tui import bridge as B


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
            p = mock.patch(target, side_effect=lambda d=self.d: _settings(d))
            p.start()
            self.addCleanup(p.stop)
        prior = os.environ.get("REDOPS_LLM_ENABLED")

        def restore():
            if prior is None:
                os.environ.pop("REDOPS_LLM_ENABLED", None)
            else:
                os.environ["REDOPS_LLM_ENABLED"] = prior
            get_settings.cache_clear()
        self.addCleanup(restore)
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


class TestNoLlmPlan(BridgeCase):
    def test_no_llm_turns_the_model_off_in_the_plan(self):
        bare = self.plan()
        self.assertTrue(bare["plan"]["llm_enabled"])
        off = self.plan(no_llm=True)
        self.assertFalse(off["plan"]["llm_enabled"])
        self.assertIn("LLM              : OFF", off["text"])
        self.assertNotEqual(bare["digest"], off["digest"])

    def test_turning_it_back_on_restores_the_base_env(self):
        self.plan(no_llm=True)
        self.assertEqual(os.environ.get("REDOPS_LLM_ENABLED"), "false")
        back_on = self.plan(no_llm=False)
        self.assertTrue(back_on["plan"]["llm_enabled"])
        self.assertNotEqual(os.environ.get("REDOPS_LLM_ENABLED"), "false")

    def test_default_is_unaffected(self):
        p = self.plan()
        self.assertTrue(p["plan"]["llm_enabled"])
        self.assertNotIn("LLM              : OFF", p["text"])


class TestNoLlmStart(BridgeCase):
    def test_start_applies_no_llm_and_it_is_on_the_run(self):
        _, eid = self.start(no_llm=True)
        self.assertTrue(self.bridge.runs[eid].no_llm)
        self.assertEqual(os.environ.get("REDOPS_LLM_ENABLED"), "false")
        snap = self.bridge.m_snapshot(eid)
        self.assertTrue(snap["no_llm"])

    def test_a_later_plan_turning_it_on_does_not_change_an_already_started_run(self):
        _, eid = self.start(no_llm=True)
        self.assertTrue(self.bridge.runs[eid].no_llm)
        # another plan preview (e.g. for a second tab) turning the model back on must not
        # retroactively relabel the run that is already going
        self.plan(no_llm=False)
        self.assertTrue(self.bridge.runs[eid].no_llm)


if __name__ == "__main__":
    unittest.main()
