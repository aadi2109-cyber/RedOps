"""Investigator playbooks: classification, read/exploit gating, depth and budget caps."""
from __future__ import annotations

import asyncio
import unittest

import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from redops.core import investigator as inv


def _inv(*args, **kwargs):
    return asyncio.run(inv.investigate(*args, **kwargs))


def _ok(evidence=None, children=None):
    return lambda step: inv.StepResult(ok=True, evidence=evidence or {}, child_findings=children or [])


class TestClassify(unittest.TestCase):
    def test_form_maps_to_sqli(self):
        self.assertEqual(inv.classify({"type": "web_form"}), "sqli_param")

    def test_sensitive_path_maps_to_exposed(self):
        self.assertEqual(inv.classify({"type": "vulnerability", "title": "[A05] Sensitive Path Exposed — /phpinfo.php"}), "exposed_path")

    def test_info_header_has_no_playbook(self):
        self.assertIsNone(inv.classify({"type": "vulnerability", "title": "Missing Header X Frame Options"}))


class TestGating(unittest.TestCase):
    def test_exploit_step_not_run_without_approval(self):
        ran = []
        def run(step):
            ran.append(step.name)
            return inv.StepResult(ok=True)
        res = _inv({"finding_id": "f1", "type": "web_form", "value": "http://x/login"}, run)
        self.assertEqual(ran, ["reverify_form"])
        self.assertEqual([s.name for s in res.pending_approvals], ["detect_sqli"])
        self.assertEqual(res.new_status, "verified")

    def test_exploit_step_runs_when_approved(self):
        ran = []
        def run(step):
            ran.append(step.name)
            return inv.StepResult(ok=True)
        res = _inv({"finding_id": "f1", "type": "web_form", "value": "http://x/login"},
                              run, approved=lambda s: True)
        self.assertEqual(ran, ["reverify_form", "detect_sqli"])
        self.assertEqual(res.pending_approvals, [])

    def test_failed_step_blocks_investigation(self):
        res = _inv({"finding_id": "f1", "type": "web_path", "title": "Sensitive Path Exposed", "value": "http://x/p"},
                              lambda s: inv.StepResult(ok=False))
        self.assertEqual(res.new_status, "blocked")


class TestDepthAndBudget(unittest.TestCase):
    def test_children_recurse_up_to_max_depth(self):
        child = {"finding_id": "c", "type": "web_path", "title": "Sensitive Path Exposed", "value": "http://x/a"}
        res = _inv({"finding_id": "root", "type": "web_path", "title": "Sensitive Path Exposed", "value": "http://x/"},
                              _ok(children=[child]), max_depth=1)
        self.assertEqual(len(res.children), 1)
        # depth 1 child does not spawn grandchildren when max_depth=1
        self.assertEqual(res.children[0].children, [])

    def test_budget_caps_total_steps(self):
        child = {"finding_id": "c", "type": "web_path", "title": "Sensitive Path Exposed", "value": "http://x/a"}
        res = _inv({"finding_id": "root", "type": "web_path", "title": "Sensitive Path Exposed", "value": "http://x/"},
                              _ok(children=[child, child]), max_depth=5, budget=[1])
        self.assertEqual(len(res.steps_run), 1)

    def test_unclassified_finding_is_no_op(self):
        res = _inv({"finding_id": "f", "type": "open_port"}, _ok())
        self.assertIsNone(res.playbook)
        self.assertEqual(res.steps_run, [])


if __name__ == "__main__":
    unittest.main()


class TestPlaybookOptionsMeetTheTaskContract(unittest.TestCase):
    def test_every_step_builds_options_its_capability_accepts(self):
        from redops.core.investigator import playbook_steps
        from redops.core.task_contract import validate_llm_options
        finding = {"value": "http://localhost:9000/.ssh", "evidence": {"params": ["id"]}}
        for playbook in ("exposed_path", "sqli_param", "missing_auth"):
            for step in playbook_steps(playbook, finding):
                with self.subTest(step=step.name):
                    validate_llm_options(step.capability, step.options)

    def test_steps_carry_the_port_and_path_from_the_finding_url(self):
        from redops.core.investigator import playbook_steps
        step = playbook_steps("sqli_param", {"value": "http://h:8080/a/b"})[1]
        self.assertEqual(step.options, {"port": 8080, "path": "/a/b"})
