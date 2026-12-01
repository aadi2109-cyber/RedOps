"""A mistyped URL scheme (htpp://) must be refused, not treated as an in-scope bare host."""
from __future__ import annotations

import unittest

from redops.core.scope_gate import ScopeDefinition, ScopeGate, ScopeViolation
from redops.preflight import build_preflight
from redops.runbooks.library import RUNBOOKS


class TestSchemeValidation(unittest.TestCase):
    def setUp(self):
        self.scope = ScopeDefinition(domains=["localhost"], allowed_ports=[32768])
        self.gate = ScopeGate(self.scope)

    def test_typo_scheme_is_rejected(self):
        for bad in ("htpp://localhost", "ftp://localhost:32768", "tcp://localhost:32768"):
            reason = self.gate.rejection_reason(bad)
            self.assertIsNotNone(reason, bad)
            self.assertIn("unsupported scheme", reason)
            with self.assertRaises(ScopeViolation):
                self.gate.check(bad)

    def test_http_https_and_bare_hosts_still_work(self):
        for ok in ("http://localhost:32768", "https://localhost:32768", "localhost", "LOCALHOST:32768"):
            self.assertIsNone(self.gate.rejection_reason(ok), ok)

    def test_preflight_marks_a_typo_target_out_of_scope(self):
        plan = build_preflight(target="htpp://localhost", scope_definition=self.scope,
                               runbook=RUNBOOKS["full-pentest"], enforce_ports=True)
        self.assertFalse(plan.target_in_scope)
        self.assertIn("unsupported scheme", plan.target_rejection)


if __name__ == "__main__":
    unittest.main()
