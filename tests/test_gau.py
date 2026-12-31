import subprocess
import unittest
from unittest import mock

from redops.adapters.scanning.gau import GauAdapter


class TestParse(unittest.TestCase):
    def test_parses_jsonl_urls_and_dedupes(self):
        a = GauAdapter()
        raw = (
            '{"url":"http://example.com/vulnerabilities/sqli/?id=1"}\n'
            '{"url":"http://example.com/vulnerabilities/sqli/?id=1"}\n'
            '{"url":"http://example.com/about"}\n'
        )
        parsed = a.parse(raw)
        self.assertEqual(len(parsed), 3)
        normalized = a.normalize(parsed)
        self.assertEqual(len(normalized), 2)
        self.assertEqual(normalized[0]["value"], "/vulnerabilities/sqli/")
        self.assertEqual(normalized[0]["confidence"], "MEDIUM")

    def test_garbage_output_is_marked_unusable(self):
        a = GauAdapter()
        a.parse("not json")
        self.assertTrue(a.report.failed)


class TestCommand(unittest.TestCase):
    def test_strips_scheme_and_port_for_the_host_argument(self):
        a = GauAdapter()
        captured = {}

        def fake(command, **kw):
            captured["command"] = command
            return subprocess.CompletedProcess(command, 0, "", "")

        with mock.patch.object(GauAdapter, "run_command", side_effect=fake):
            a.execute("http://app.example.com:8080/x", {})
        self.assertEqual(captured["command"][-1], "app.example.com")


if __name__ == "__main__":
    unittest.main()
