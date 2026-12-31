import subprocess
import unittest
from unittest import mock

from redops.adapters.scanning.gobuster import GobusterAdapter


class TestParse(unittest.TestCase):
    def test_parses_result_lines(self):
        a = GobusterAdapter()
        raw = (
            "http://127.0.0.1:32768/robots.txt (Status: 200) [Size: 26]\n"
            "http://127.0.0.1:32768/phpinfo.php (Status: 302) [Size: 0] [--> login.php]\n"
        )
        parsed = a.parse(raw)
        self.assertEqual(len(parsed), 2)
        normalized = a.normalize(parsed)
        self.assertEqual(normalized[0]["value"], "/robots.txt")
        self.assertEqual(normalized[0]["confidence"], "HIGH")
        self.assertEqual(normalized[1]["value"], "/phpinfo.php")
        self.assertEqual(normalized[1]["confidence"], "MEDIUM")

    def test_banner_and_blank_lines_are_ignored(self):
        a = GobusterAdapter()
        raw = "===============================================================\n\n"
        self.assertEqual(a.parse(raw), [])


class TestCommand(unittest.TestCase):
    def execute(self, options: dict, target="app.example.com"):
        a = GobusterAdapter()
        captured = {}

        def fake(command, **kw):
            captured["command"] = command
            return subprocess.CompletedProcess(command, 0, "", "")

        with mock.patch.object(GobusterAdapter, "run_command", side_effect=fake):
            a.execute(target, options)
        a.cleanup()
        return captured

    def test_non_standard_port_is_plain_http(self):
        cmd = self.execute({"port": 32768, "wordlist": "builtin"})["command"]
        self.assertEqual(cmd[cmd.index("-u") + 1], "http://app.example.com:32768")

    def test_known_https_port_is_https(self):
        cmd = self.execute({"port": 8443, "wordlist": "builtin"})["command"]
        self.assertEqual(cmd[cmd.index("-u") + 1], "https://app.example.com:8443")


if __name__ == "__main__":
    unittest.main()
