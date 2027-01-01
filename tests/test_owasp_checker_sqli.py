from __future__ import annotations

import unittest
from unittest import mock

from redops.adapters.scanning.owasp_checker import OwaspCheckerAdapter
from redops.core.scope_aware_http import HttpResponse


def _resp(body: str, url: str = "http://app.example.com/"):
    return HttpResponse(status=200, headers={}, body=body.encode(), url=url)


class TestOwaspCheckerSqliErrorBased(unittest.TestCase):
    """Regression test for a false positive found in a live engagement: a
    non-SQL "syntax error" (here, a shell error from an OS-command-injection
    sink) was being labeled as confirmed SQL injection, because the detector's
    marker list included the bare, engine-agnostic substring "syntax error"."""

    def _run_sqli_check(self, probe_bodies: list[str]):
        a = OwaspCheckerAdapter()
        bodies_iter = iter(probe_bodies)

        def fake(method, url, **kw):
            try:
                body = next(bodies_iter)
            except StopIteration:
                body = "<html>ok</html>"
            return _resp(body, url=url)

        with mock.patch.object(OwaspCheckerAdapter, "http_request", side_effect=fake):
            a._check_sqli("http://app.example.com/ping", ["host"], "GET")
        return a._vulns

    def test_shell_syntax_error_is_not_flagged_as_sqli(self):
        # The real response a shell-based command-injection sink gives for a
        # single-quote payload — contains the words "syntax error" but is not
        # a database error at all.
        vulns = self._run_sqli_check(
            ["/bin/sh: 1: Syntax error: Unterminated quoted string"] * 3
        )
        self.assertEqual(vulns, [])

    def test_genuine_db_error_is_still_flagged(self):
        vulns = self._run_sqli_check(
            ["sqlite3.OperationalError: unrecognized token"] * 3
        )
        self.assertEqual(len(vulns), 1)
        self.assertEqual(vulns[0]["check"], "sqli_error_based")

    def test_mysql_syntax_error_is_still_flagged(self):
        vulns = self._run_sqli_check(
            ["You have an error in your SQL syntax; check the manual"] * 3
        )
        self.assertEqual(len(vulns), 1)
        self.assertEqual(vulns[0]["check"], "sqli_error_based")


if __name__ == "__main__":
    unittest.main()
