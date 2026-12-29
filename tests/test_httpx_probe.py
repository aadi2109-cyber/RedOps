"""http_probe (httpx): which host:port pairs speak HTTP. No binary is run; output is canned."""
from __future__ import annotations

import json
import subprocess
import unittest
from unittest import mock

from redops.adapters.scanning.httpx_probe import HttpxAdapter
from redops.core.capability_registry import CAPABILITY_REGISTRY, TOOL_ALIASES
from redops.core.plugin_registry import PluginRegistry
from redops.core.target import TARGET_CAPABILITY_MAP, TargetType
from redops.runbooks.library import OBJECTIVE_TEMPLATE_MAP

import redops.adapters.registry  # noqa: F401  (registers adapters)


def _line(**kw) -> str:
    base = {"url": "http://app.example.com:8123", "status_code": 200, "title": "ClickHouse", "webserver": "nginx",
            "content_type": "text/html", "tech": ["Nginx"], "failed": False}
    base.update(kw)
    return json.dumps(base)


class TestParsing(unittest.TestCase):
    def run_probe(self, raw: str, target: str = "app.example.com"):
        a = HttpxAdapter()
        a._target = target
        parsed = a.parse(raw)
        return a, a.produce_findings(a.normalize(parsed), "eng-1")

    def test_a_non_standard_port_becomes_a_web_host_finding(self):
        a, findings = self.run_probe(_line())
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual((f.type, f.target, f.port), ("web_host", "app.example.com", 8123))
        self.assertEqual(f.evidence["title"], "ClickHouse")
        self.assertEqual(f.evidence["tech"], ["Nginx"])
        self.assertIn("[200 ClickHouse]", f.title)

    def test_default_ports_follow_the_scheme(self):
        _, findings = self.run_probe("\n".join([_line(url="https://app.example.com"),
                                                _line(url="http://app.example.com")]))
        self.assertEqual(sorted(f.port for f in findings), [80, 443])

    def test_failed_probes_and_bad_lines_are_dropped_and_noted(self):
        a, findings = self.run_probe("\n".join([_line(failed=True), "not json", _line()]))
        self.assertEqual(len(findings), 1)
        self.assertTrue(any("not valid JSON" in w for w in a.report.warnings))

    def test_only_garbage_is_a_visible_parse_failure(self):
        a, findings = self.run_probe("garbage")
        self.assertEqual(findings, [])
        self.assertEqual(a.report.failed, 1)

    def test_a_result_for_another_host_is_ignored(self):
        a, findings = self.run_probe(_line(url="http://elsewhere.example.net/"))
        self.assertEqual(findings, [])
        self.assertTrue(a.report.warnings)

    def test_untrusted_text_is_bounded_and_single_line(self):
        _, findings = self.run_probe(_line(title="x" * 5000 + "\nsecond line"))
        title = findings[0].evidence["title"]
        self.assertLessEqual(len(title), 300)
        self.assertNotIn("\n", title)


# A line exactly as httpx v1.13.1 printed it for a local server (captured by running the binary).
REAL_LINE = ('{"timestamp":"2026-12-29T17:06:33.584522835Z","port":"8123","url":"http://127.0.0.1:8123",'
             '"input":"127.0.0.1:8123","title":"ClickHouse Admin","scheme":"http","webserver":"SimpleHTTP/0.6 '
             'Python/3.13.18","content_type":"text/html","method":"GET","host":"127.0.0.1","host_ip":"127.0.0.1",'
             '"path":"/","a":["127.0.0.1"],"tech":["Python:3.13.18","SimpleHTTP:0.6"],"words":2,"lines":1,'
             '"status_code":200,"content_length":73,"failed":false,"knowledgebase":{"pHash":0}}')


class TestRealOutput(unittest.TestCase):
    def test_output_captured_from_httpx_1_13_1_parses(self):
        a = HttpxAdapter()
        a._target = "127.0.0.1"
        findings = a.produce_findings(a.normalize(a.parse(REAL_LINE)), "eng-1")
        self.assertEqual([(f.port, f.evidence["status_code"], f.evidence["title"]) for f in findings],
                         [(8123, 200, "ClickHouse Admin")])
        self.assertEqual(findings[0].evidence["tech"], ["Python:3.13.18", "SimpleHTTP:0.6"])

    def test_version_comes_from_the_version_line_not_the_banner(self):
        out = "    __    __  __       _  __\n   / /_  / /_/ /_____| |/ /\n[INF] Current Version: v1.13.1\n"
        a = HttpxAdapter()
        with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, "", out)):
            a.prepare()
        self.assertEqual(a._tool_version, "[INF] Current Version: v1.13.1")


class TestCommand(unittest.TestCase):
    def execute(self, options: dict, target="app.example.com"):
        a = HttpxAdapter()
        captured = {}

        def fake(command, **kw):
            captured["command"] = command
            captured["input"] = open(command[command.index("-l") + 1]).read()
            return subprocess.CompletedProcess(command, 0, "", "")

        with mock.patch.object(HttpxAdapter, "run_command", side_effect=fake):
            a.execute(target, options)
        a.cleanup()
        return captured

    def test_probes_exactly_the_given_ports(self):
        got = self.execute({"ports": [8123, 443]})
        self.assertEqual(got["input"].split(), ["app.example.com:8123", "app.example.com:443"])

    def test_without_ports_it_probes_only_the_default_port(self):
        self.assertEqual(self.execute({})["input"].split(), ["app.example.com:80"])

    def test_junk_ports_are_dropped(self):
        got = self.execute({"ports": ["80; rm -rf /", 99999, "8080"]})
        self.assertEqual(got["input"].split(), ["app.example.com:8080"])

    def test_redirects_stay_on_the_host_and_no_update_check_is_made(self):
        cmd = self.execute({"ports": [80]})["command"]
        self.assertIn("-follow-host-redirects", cmd)
        self.assertNotIn("-follow-redirects", cmd)
        self.assertIn("-duc", cmd)
        self.assertEqual(cmd[0], "httpx")

    def test_a_url_target_is_reduced_to_its_host(self):
        got = self.execute({"ports": [80]}, target="http://app.example.com:80/x")
        self.assertEqual(got["input"].split(), ["app.example.com:80"])


class TestWiring(unittest.TestCase):
    def test_capability_adapter_alias_and_target_types(self):
        self.assertEqual(TOOL_ALIASES["httpx"], "http_probe")
        self.assertIn("http_probe", CAPABILITY_REGISTRY)
        self.assertIsNotNone(PluginRegistry.get_instance().get_by_tool_id("httpx"))
        for t in (TargetType.DOMAIN, TargetType.IP, TargetType.URL):
            self.assertIn("http_probe", TARGET_CAPABILITY_MAP[t])

    def test_web_chains_probe_after_the_port_scan_and_before_path_discovery(self):
        for runbook in ("web-surface", "api-audit", "full-pentest"):
            for ttype in ("domain", "ip", "url"):
                first = OBJECTIVE_TEMPLATE_MAP[runbook][ttype][0].capabilities
                self.assertIn("http_probe", first, f"{runbook}/{ttype}")
                self.assertLess(first.index("port_scan"), first.index("http_probe"))
                self.assertLess(first.index("http_probe"), first.index("web_path_discovery"))


if __name__ == "__main__":
    unittest.main()
