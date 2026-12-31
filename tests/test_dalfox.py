import subprocess
import unittest
from unittest import mock

from redops.adapters.exploitation.dalfox import DalfoxAdapter

# A real jsonl capture from dalfox 3.4.1 scanning a locally reflected XSS
# (python http.server echoing ?q= unescaped into the page), skip-mining-dom.
_REAL_JSONL = (
    '{"meta":{"credentials":false,"custom_headers":[],"dalfox_version":"3.4.1",'
    '"dedup_mode":"exact","failed_requests":0,"findings_count":1,"incomplete":false,'
    '"scan_duration_ms":18,"target_summary":[{"findings_count":1,"method":"GET",'
    '"status":"findings","target":"http://127.0.0.1:8998/?q=test"}],'
    '"targets":["http://127.0.0.1:8998/?q=test"],"targets_deduplicated":0,"total_requests":19}}\n'
    '{"confidence":"high","confidence_reason":"payload reached an executable position in the '
    'parsed response","cwe":"CWE-79","data":"http://127.0.0.1:8998/?q=%3Csvg%20onload%3Dalert'
    '%281%29%20class%3Ddlx9d3835cd%3E","detection_method":"reflection","evidence":"DOM '
    'verification successful for param q (DOM marker)","inject_type":"inHTML","location":'
    '"Query","message_id":606,"method":"GET","param":"q",'
    '"payload":"<svg onload=alert(1) class=dlx9d3835cd>","severity":"High","type":"V",'
    '"type_description":"Vulnerable - dalfox asserts this input is exploitable; act on it"}\n'
    '{"confidence":"low","cwe":"CWE-79","data":"http://127.0.0.1:8998/?q=foo","inject_type":'
    '"inHTML","location":"Query","method":"GET","param":"r","payload":"foo","severity":"Low",'
    '"type":"R","type_description":"Reflected - not confirmed executable"}\n'
)


class TestCommand(unittest.TestCase):
    def execute(self, options: dict, target="app.example.com"):
        a = DalfoxAdapter()
        captured = {}

        def fake(command, **kw):
            captured["command"] = command
            return subprocess.CompletedProcess(command, 0, "", "")

        with mock.patch.object(DalfoxAdapter, "run_command", side_effect=fake), \
             mock.patch("redops.adapters.exploitation.dalfox.shutil.which", return_value="/usr/bin/dalfox"):
            a.execute(target, options)
        a.cleanup()
        return captured

    def test_builds_scan_command_with_jsonl_format(self):
        cmd = self.execute({"path": "/search"})["command"]
        self.assertIn("scan", cmd)
        self.assertIn("http://app.example.com:80/search", cmd)
        self.assertIn("--format", cmd)
        self.assertEqual(cmd[cmd.index("--format") + 1], "jsonl")

    def test_no_cookie_option_means_no_cookies_flag(self):
        cmd = self.execute({"path": "/"})["command"]
        self.assertNotIn("--cookies", cmd)

    def test_cookie_option_is_passed_through(self):
        cmd = self.execute({"path": "/", "cookie": "PHPSESSID=abc123"})["command"]
        self.assertIn("--cookies", cmd)
        self.assertEqual(cmd[cmd.index("--cookies") + 1], "PHPSESSID=abc123")

    def test_known_https_port_is_https(self):
        cmd = self.execute({"port": 8443, "path": "/"})["command"]
        self.assertIn("https://app.example.com:8443/", cmd)

    def test_non_standard_port_is_plain_http(self):
        cmd = self.execute({"port": 32768, "path": "/"})["command"]
        self.assertIn("http://app.example.com:32768/", cmd)


class TestParseAndFindings(unittest.TestCase):
    def test_only_confirmed_v_findings_are_kept(self):
        a = DalfoxAdapter()
        parsed = a.parse(_REAL_JSONL)
        # The meta line and the "R" (unconfirmed) line are both dropped.
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["type"], "V")
        self.assertEqual(parsed[0]["param"], "q")

    def test_normalize_and_produce_findings(self):
        a = DalfoxAdapter()
        parsed = a.parse(_REAL_JSONL)
        normalized = a.normalize(parsed)
        findings = a.produce_findings(normalized, "eng-1")
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.type, "exploited_vuln")
        self.assertEqual(f.severity, "high")
        self.assertIn("q", f.title)
        self.assertEqual(f.producing_tool, "dalfox")

    def test_garbage_and_empty_input_parse_to_nothing(self):
        a = DalfoxAdapter()
        self.assertEqual(a.parse(""), [])
        self.assertEqual(a.parse("not json\n{also not json"), [])


if __name__ == "__main__":
    unittest.main()
