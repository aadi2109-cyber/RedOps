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


class TestNoFormsIsNotAFailure(unittest.TestCase):
    """Regression: sqlmap exits 1 — the same code it uses for a real
    malfunction — when --forms finds no <form> at all on the given URL. That
    is a legitimate negative result (the page just isn't a form page), not a
    tool failure, so it must not be reported as one.
    """

    _NO_FORMS_STDOUT = (
        "[*] starting @ 09:04:01 /2027-01-02/\n"
        "[09:04:01] [CRITICAL] there were no forms found at the given target URL\n"
        "[09:04:01] [WARNING] your sqlmap version is outdated\n"
        "[*] ending @ 09:04:01 /2027-01-02/\n"
    )

    def _run(self, stdout: str, returncode: int = 1) -> SqlmapAdapter:
        # Patch the low-level subprocess runner (not SqlmapAdapter.run_command
        # itself), so the real ToolAdapter.run_command still executes and
        # records into self.report exactly as it would for a live sqlmap run.
        a = SqlmapAdapter()

        def fake(command, **kw):
            return subprocess.CompletedProcess(command, returncode, stdout, "")

        with mock.patch("redops.adapters.base.run_command", side_effect=fake):
            a.execute("app.example.com", {"path": "/"})
        a.cleanup()
        return a

    def test_no_forms_found_is_reclassified_as_clean(self):
        a = self._run(self._NO_FORMS_STDOUT)
        self.assertEqual(a.report.failed, 0)
        self.assertEqual(a.report.completed, 1)
        self.assertEqual(a.report.errors, [])

    def test_other_nonzero_exits_are_left_as_real_failures(self):
        a = self._run("[09:04:01] [CRITICAL] unable to connect to the target URL\n")
        self.assertEqual(a.report.failed, 1)
        self.assertEqual(a.report.completed, 0)

    def test_success_exit_is_unaffected(self):
        a = self._run("sqlmap identified the following injection point(s)\n", returncode=0)
        self.assertEqual(a.report.failed, 0)
        self.assertEqual(a.report.completed, 1)


if __name__ == "__main__":
    unittest.main()
