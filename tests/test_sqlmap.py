import subprocess
import unittest
from unittest import mock

from redops.adapters.exploitation.sqlmap import SqlmapAdapter


class TestCommand(unittest.TestCase):
    def execute(self, options: dict, target="app.example.com"):
        a = SqlmapAdapter()
        captured = {}

        def fake(command, **kw):
            captured["command"] = command
            return subprocess.CompletedProcess(command, 0, "", "")

        with mock.patch.object(SqlmapAdapter, "run_command", side_effect=fake):
            a.execute(target, options)
        a.cleanup()
        return captured

    def test_no_cookie_option_means_no_cookie_flag(self):
        cmd = self.execute({"path": "/vulnerabilities/sqli/"})["command"]
        self.assertNotIn("--cookie", cmd)

    def test_cookie_option_is_passed_through(self):
        cmd = self.execute({
            "path": "/vulnerabilities/sqli/",
            "cookie": "PHPSESSID=abc123; security=low",
        })["command"]
        self.assertIn("--cookie", cmd)
        self.assertEqual(cmd[cmd.index("--cookie") + 1], "PHPSESSID=abc123; security=low")

    def test_empty_cookie_option_means_no_cookie_flag(self):
        cmd = self.execute({"path": "/", "cookie": ""})["command"]
        self.assertNotIn("--cookie", cmd)

    def test_non_standard_port_is_plain_http_not_https(self):
        # Regression: used to default to https for any port outside a hardcoded
        # {80, 8080, 8000}, breaking every plain-HTTP target on another port
        # (e.g. a docker-mapped port like DVWA's 32768).
        cmd = self.execute({"port": 32768, "path": "/"})["command"]
        self.assertIn("-u", cmd)
        self.assertEqual(cmd[cmd.index("-u") + 1], "http://app.example.com:32768/")

    def test_known_https_port_is_https(self):
        cmd = self.execute({"port": 8443, "path": "/"})["command"]
        self.assertEqual(cmd[cmd.index("-u") + 1], "https://app.example.com:8443/")


if __name__ == "__main__":
    unittest.main()
