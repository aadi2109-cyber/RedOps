"""The handoff package: report.md for a person, findings.json for another tool.

Unit tests build reports from synthetic findings; the end-to-end test runs the offline fixture
engagement without a model and checks the package written at the end of the run matches the one
the CLI rebuilds later from the database, the ledger and summary.json alone.
"""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from typer.testing import CliRunner

from redops import runtime
from redops.config import get_settings
from redops.core.event_bus import EventBus
from redops.core.scope_gate import ScopeDefinition
from redops.preflight import Confirmation, build_preflight
from redops.reporting.package import export_engagement
from redops.reporting.report import SCHEMA, JsonReporter, MarkdownReporter, ReportBuilder
from redops.runbooks.library import get_runbook

from tests.fixture_support import FixtureSite, import_fixture_har, offline_runtime


def finding(**kw):
    base = dict(finding_id="aaaaaaaa-0000", title="t", severity="info", type="open_port", target="10.0.0.5",
                phase="scanning", description="", state="observed", cvss_score=0.0, producing_tool="nmap",
                evidence={}, operation_id="", evidence_id="", evidence_hash="", port=None, path=None)
    base.update(kw)
    return SimpleNamespace(**base)


ENGAGEMENT = SimpleNamespace(engagement_id="eng-1", target="10.0.0.5", target_type="ip", runbook_id="web-surface",
                             goal_description="map it", started_at=None, completed_at=None)


class TestGroupingAndOrder(unittest.TestCase):
    def build(self, findings, **kw):
        return ReportBuilder().build(ENGAGEMENT, findings, **kw)

    def test_plain_facts_are_surface_and_everything_else_is_an_issue(self):
        r = self.build([
            finding(finding_id="p1", type="open_port", port=22, evidence={"service": "ssh", "version": "OpenSSH 9"}),
            finding(finding_id="v1", type="vulnerability", severity="high", title="SQL injection"),
            finding(finding_id="c1", type="web_vulnerability", severity="info",
                    evidence={"needs_confirmation": True, "confidence": "LOW"}),
        ])
        self.assertEqual([f.finding_id for f in r.surface], ["p1"])
        self.assertEqual({f.finding_id for f in r.issues}, {"v1", "c1"})

    def test_confirmed_first_then_severity_then_unconfirmed_candidates(self):
        r = self.build([
            finding(finding_id="cand", type="idor_candidate", severity="high", evidence={"needs_confirmation": True}),
            finding(finding_id="low", type="vulnerability", severity="low"),
            finding(finding_id="crit", type="vulnerability", severity="critical"),
        ])
        self.assertEqual([f.finding_id for f in r.issues], ["crit", "low", "cand"])


class TestMarkdown(unittest.TestCase):
    def render(self, findings, **kw):
        r = ReportBuilder().build(ENGAGEMENT, findings, **kw)
        return MarkdownReporter().render(r)

    def test_an_issue_carries_its_evidence_location_and_how_to_look_again(self):
        ops = {"op1": {"tool": "owasp_checker", "capability": "web_vuln_scan", "target": "10.0.0.5",
                       "options": {"ports": [8080]}}}
        md = self.render([finding(
            finding_id="deadbeef-1", type="vulnerability", severity="high", title="Reflected XSS", port=8080,
            path="/search", operation_id="op1", evidence_id="ev1", evidence_hash="ab" * 32,
            description="q is reflected unescaped", evidence={"param": "q", "payload": "<x>"})],
            operations=ops)
        self.assertIn("Reflected XSS", md)
        self.assertIn("`10.0.0.5:8080/search`", md)
        self.assertIn('"param": "q"', md)              # the evidence itself, not just a pointer
        self.assertIn("re-run `web_vuln_scan`", md)    # how to look again
        self.assertIn("operation `op1`", md)
        self.assertIn("ev1", md)

    def test_unconfirmed_candidates_are_labelled(self):
        md = self.render([finding(type="idor_candidate", severity="medium", title="Possible IDOR",
                                  evidence={"needs_confirmation": True, "confidence": "LOW"})])
        self.assertIn("not confirmed", md)

    def test_open_ports_are_a_per_host_table_not_findings(self):
        md = self.render([finding(finding_id="p1", type="open_port", port=443,
                                  evidence={"service": "https", "version": "nginx 1.18", "protocol": "tcp"})])
        self.assertIn("## Attack surface", md)
        self.assertIn("| 443 | tcp | https | nginx 1.18 |", md)
        issues_section = md.split("## Findings to work on")[1].split("## Attack surface")[0]
        self.assertNotIn("443", issues_section)

    def test_one_host_is_one_group_however_findings_name_it(self):
        md = self.render([
            finding(finding_id="p1", type="open_port", port=80, evidence={"service": "http"}),
            finding(finding_id="w1", type="web_path", target="", port=80, path="/admin"),
            finding(finding_id="f1", type="web_form", target="http://10.0.0.5:80/login",
                    evidence={"url": "http://10.0.0.5:80/login", "method": "POST", "params": ["user"]}),
        ])
        surface = md.split("## Attack surface")[1]
        self.assertEqual(surface.count("### "), 1)
        self.assertIn("### 10.0.0.5", surface)
        self.assertIn("`:80/admin`", surface)
        self.assertIn("POST http://10.0.0.5:80/login", surface)

    def test_evidence_is_redacted_and_long_evidence_is_cut(self):
        md = self.render([finding(type="vulnerability", severity="low",
                                  evidence={"note": "x" * 5000, "authorization": "Bearer abc.def.ghi-secret"})])
        self.assertNotIn("abc.def.ghi-secret", md)
        self.assertIn("truncated", md)

    def test_not_covered_lists_what_did_not_run(self):
        run = {"status": "partial", "verdict": "INCOMPLETE", "reasons": ["not run: vuln_scan (no installed tool)"],
               "llm_enabled": False,
               "unrun_capabilities": [{"objective": "o", "capability": "vuln_scan", "reason": "no installed tool provides it"}],
               "failed_objectives": []}
        gates = [{"phase": "exploitation", "decision": "declined", "actor": "operator(cli)"}]
        md = self.render([], run=run, gates=gates, tool_inventory={"nuclei": False, "nmap": True})
        not_covered = md.split("## Not covered")[1].split("## Summary")[0]
        self.assertIn("vuln_scan did not run (no installed tool provides it)", not_covered)
        self.assertIn("gate 'exploitation' was declined by operator(cli)", not_covered)
        self.assertIn("nuclei", not_covered)
        self.assertNotIn("nmap", not_covered)  # installed tools are not listed
        self.assertIn("INCOMPLETE", md)
        self.assertIn("no model was called", md)


class TestJson(unittest.TestCase):
    def test_schema_group_and_confirmation_are_in_the_findings_file(self):
        r = ReportBuilder().build(ENGAGEMENT, [
            finding(finding_id="p1", type="open_port", port=22),
            finding(finding_id="c1", type="idor_candidate", severity="high", evidence={"needs_confirmation": True}),
        ])
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "findings.json"
            JsonReporter().write(r, path)
            data = json.loads(path.read_text())
        self.assertEqual(data["schema"], SCHEMA)
        by_id = {f["id"]: f for f in data["findings"]}
        self.assertEqual(by_id["p1"]["group"], "surface")
        self.assertEqual(by_id["c1"]["group"], "issue")
        self.assertFalse(by_id["c1"]["confirmed"])
        self.assertEqual(data["summary"]["issues"], 1)
        self.assertEqual(data["summary"]["surface_facts"], 1)


class TestPackageFromARun(unittest.TestCase):
    def setUp(self):
        EventBus.reset()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.site = FixtureSite()
        self.site.__enter__()
        self.addCleanup(self.site.__exit__, None, None, None)
        self.scope = ScopeDefinition(cidr_ranges=["127.0.0.0/8"], allowed_ports=[self.site.port])
        patcher = mock.patch.dict(os.environ, {"REDOPS_LLM_ENABLED": "false"})
        patcher.start()
        self.addCleanup(get_settings.cache_clear)
        self.addCleanup(patcher.stop)

    def test_run_writes_the_package_and_the_cli_rebuilds_the_same_one(self):
        def gate(event, orch):
            orch.approve_gate(event.engagement_id, event.payload.get("phase", event.payload.get("reason")))

        with offline_runtime(self.dir, self.site.port):
            plan = build_preflight(target="127.0.0.1", scope_definition=self.scope,
                                   runbook=get_runbook("web-surface"), settings=get_settings(), enforce_ports=True)
            summary = runtime.run_engagement(
                target="127.0.0.1", scope_definition=self.scope, scope_path=self.dir / "scope.yaml",
                runbook="web-surface", gate_handler=gate, question_handler=import_fixture_har,
                confirmation=Confirmation(plan.digest, "handoff-test"))
            eid = summary["engagement_id"]

            folder = self.dir / "engagements" / eid
            self.assertEqual(sorted(p.name for p in folder.iterdir()), ["findings.json", "report.md", "summary.json"])
            self.assertEqual(Path(summary["report"]).resolve(), (folder / "findings.json").resolve())
            self.assertEqual(Path(summary["report_md"]).resolve(), (folder / "report.md").resolve())

            first_md = (folder / "report.md").read_text()
            data = json.loads((folder / "findings.json").read_text())
            self.assertEqual(data["run"]["llm_enabled"], False)
            self.assertEqual(data["run"]["verdict"], "INCOMPLETE")
            self.assertEqual({u["capability"] for u in data["run"]["unrun_capabilities"]},
                             {"vuln_scan", "cve_correlation"})
            self.assertEqual(data["scope"]["cidr_ranges"], ["127.0.0.0/8"])
            self.assertEqual([g["decision"] for g in data["gates"]], ["approved"])
            self.assertTrue(any(f["group"] == "issue" and f["recheck"] for f in data["findings"]))
            self.assertIn("## Not covered", first_md)
            self.assertIn("vuln_scan did not run", first_md)
            self.assertIn("127.0.0.0/8", first_md)

            # Later, from the CLI: nothing from the run is in memory any more.
            for f in folder.iterdir():
                f.unlink()
            from redops.main import app
            result = CliRunner().invoke(app, ["report", "--engagement-id", eid])
            self.assertEqual(result.exit_code, 0, result.output)
            rebuilt = json.loads((folder / "findings.json").read_text())
            self.assertEqual(rebuilt["summary"]["issues"], data["summary"]["issues"])
            self.assertEqual(rebuilt["summary"]["surface_facts"], data["summary"]["surface_facts"])
            self.assertEqual(rebuilt["scope"], data["scope"])
            self.assertEqual([g["decision"] for g in rebuilt["gates"]], ["approved"])
            self.assertEqual({c["capability"] for c in rebuilt["coverage"]}, {c["capability"] for c in data["coverage"]})
            # summary.json was deleted above, so the rebuild says the run summary is gone instead of guessing.
            rebuilt_md = (folder / "report.md").read_text()
            self.assertIn("not recorded", rebuilt_md)
            self.assertNotIn("Run result:** ?", rebuilt_md)
            # The operator answered the capture question and the run went on: that is not a gap.
            self.assertNotIn("awaiting_operator", rebuilt_md)

            # A single file can be requested too.
            single = self.dir / "one.md"
            result = CliRunner().invoke(app, ["report", "--engagement-id", eid, "--output", str(single)])
            self.assertEqual(result.exit_code, 0, result.output)
            self.assertIn("# RedOps report", single.read_text())

    def test_rebuild_with_summary_json_keeps_the_run_result(self):
        def gate(event, orch):
            orch.approve_gate(event.engagement_id, event.payload.get("phase", event.payload.get("reason")))

        with offline_runtime(self.dir, self.site.port):
            plan = build_preflight(target="127.0.0.1", scope_definition=self.scope,
                                   runbook=get_runbook("web-surface"), settings=get_settings(), enforce_ports=True)
            summary = runtime.run_engagement(
                target="127.0.0.1", scope_definition=self.scope, scope_path=self.dir / "scope.yaml",
                runbook="web-surface", gate_handler=gate, question_handler=import_fixture_har,
                confirmation=Confirmation(plan.digest, "handoff-test"))
            files = export_engagement(summary["engagement_id"], get_settings())
            md = Path(files["report"]).read_text()
            self.assertIn("**Run result:** INCOMPLETE", md)
            self.assertIn("- **LLM:** off", md)
            self.assertIn("**Period:**", md)


if __name__ == "__main__":
    unittest.main()
