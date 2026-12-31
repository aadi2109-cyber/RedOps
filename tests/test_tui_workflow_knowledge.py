"""Follow-up C: the TUI new-run form can attach a workflow file, its options and knowledge packs."""
from __future__ import annotations

import os
import shutil
from pathlib import Path


from tests.test_knowledge import make_pack
from tests.test_tui_bridge import BridgeCase



def _example(name: str = "web-recon.yaml") -> Path:
    import redops.workflows as w
    return Path(w.__file__).parent / "examples" / name


class TestFormWorkflowAndKnowledge(BridgeCase):
    def setUp(self):
        super().setUp()
        self.kdir = Path(self.tmp.name) / "knowledge"
        self.wdir = Path(self.tmp.name) / "wf"
        self._env = {k: os.environ.get(k) for k in ("REDOPS_KNOWLEDGE_DIR", "REDOPS_WORKFLOWS_DIR", "REDOPS_KNOWLEDGE_PACKS")}
        os.environ["REDOPS_KNOWLEDGE_DIR"] = str(self.kdir)
        os.environ["REDOPS_WORKFLOWS_DIR"] = str(self.wdir)
        os.environ.pop("REDOPS_KNOWLEDGE_PACKS", None)
        self.addCleanup(self._restore)
        from unittest import mock
        from redops.tui import bridge as B
        from tests.test_tui_bridge import _settings
        # the base case pins one Settings object; this form reads the packs from the environment, so build it fresh
        for target in ("redops.config.get_settings", "redops.runtime.get_settings", "redops.main.get_settings"):
            q = mock.patch(target, side_effect=lambda: _settings(self.tmp.name))
            q.start()
            self.addCleanup(q.stop)
        q = mock.patch.object(B, "_settings", side_effect=lambda: _settings(self.tmp.name))
        q.start()
        self.addCleanup(q.stop)
        make_pack(self.kdir, "sqli", **{"a.md": "use a single quote"})
        self.wf = Path(self.tmp.name) / "web-recon.yaml"
        shutil.copy(_example(), self.wf)

    def _restore(self):
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        from redops.config import get_settings
        get_settings.cache_clear()

    def test_extensions_lists_what_the_form_can_offer(self):
        shutil.copy(self.wf, self.wdir.mkdir() or self.wdir / "web-recon.yaml")
        ext = self.bridge().m_extensions()
        self.assertEqual([w["id"] for w in ext["workflows"]], ["web-recon"])
        self.assertIn("sqli", ext["knowledge"])

    def test_the_plan_shows_the_workflow_options_and_packs_and_the_digest_covers_them(self):
        br = self.bridge(lambda **kw: None)
        plain = self.plan(br)
        full = br.m_plan(target="app.test", scope=str(self.scope), workflow=str(self.wf),
                         workflow_options=["web_ports=80"], knowledge=["sqli"])
        self.assertIn("workflow", full["text"])
        self.assertIn("web_ports", full["text"])
        self.assertIn("knowledge pack   : sqli", full["text"])
        other = br.m_plan(target="app.test", scope=str(self.scope), workflow=str(self.wf),
                          workflow_options=["web_ports=443"], knowledge=["sqli"])
        self.assertEqual(len({plain["digest"], full["digest"], other["digest"]}), 3)

    def test_start_passes_the_bound_workflow_and_applies_the_packs_to_the_run(self):
        seen: dict = {}

        def run_fn(**kw):
            seen.update(kw)
            seen["packs_env"] = os.environ.get("REDOPS_KNOWLEDGE_PACKS")
            return {"status": "complete", "total_findings": 0, "duration_seconds": 0.1, "incomplete_runs": []}
        br = self.bridge(run_fn)
        p = br.m_plan(target="app.test", scope=str(self.scope), workflow=str(self.wf),
                      workflow_options=["web_ports=80"], knowledge="sqli")
        br.m_start(p["digest"], confirmed=True)
        self.wait_run()
        self.assertEqual(seen["workflow"].id, "web-recon")
        self.assertEqual(seen["workflow"].values["web_ports"], [80])
        self.assertEqual(seen["packs_env"], "sqli")

    def test_a_run_without_them_gets_no_workflow_and_the_process_default_packs(self):
        seen: dict = {}

        def run_fn(**kw):
            seen.update(kw)
            return {"status": "complete", "total_findings": 0, "duration_seconds": 0.1, "incomplete_runs": []}
        br = self.bridge(run_fn)
        br.m_plan(target="app.test", scope=str(self.scope), knowledge=["sqli"])           # leaves packs set ...
        p = self.plan(br)                                                                  # ... until a plan without them
        self.assertIsNone(os.environ.get("REDOPS_KNOWLEDGE_PACKS"))
        br.m_start(p["digest"], confirmed=True)
        self.wait_run()
        self.assertNotIn("workflow", seen)

    def test_bad_input_is_refused_with_the_reason_and_nothing_is_planned(self):
        br = self.bridge(lambda **kw: None)
        cases = [
            dict(workflow=str(self.wf), workflow_options=["nope=1"]),
            dict(workflow_options=["web_ports=80"]),
            dict(workflow=str(Path(self.tmp.name) / "missing.yaml")),
            dict(knowledge=["no-such-pack"]),
        ]
        for extra in cases:
            with self.assertRaises(ValueError, msg=str(extra)):
                br.m_plan(target="app.test", scope=str(self.scope), **extra)
        self.assertEqual(br._plans, {})
