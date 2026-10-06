"""Port-scope enforcement: out-of-scope port requests retarget to the allowlist."""
from __future__ import annotations

import unittest
from types import SimpleNamespace as NS

from redops.core.policy import PolicyEngine


def _engine(allowed):
    engine = PolicyEngine.__new__(PolicyEngine)
    engine._scope_gate = NS(scope=NS(allowed_ports=allowed), enforce_ports=True)
    return engine


class TestPortScopeRetarget(unittest.TestCase):
    def test_out_of_scope_request_scans_allowed_ports(self):
        task = NS(options={"ports": "80"})
        ok, reason = _engine([56])._enforce_ports(task, "port_scan")
        self.assertTrue(ok, reason)
        self.assertEqual(task.options["ports"], "56")

    def test_mixed_request_keeps_only_in_scope_ports(self):
        task = NS(options={"ports": "80,443,56"})
        ok, _ = _engine([56])._enforce_ports(task, "port_scan")
        self.assertTrue(ok)
        self.assertEqual(task.options["ports"], "56")

    def test_no_port_request_uses_allowlist(self):
        task = NS(options={})
        ok, _ = _engine([56])._enforce_ports(task, "port_scan")
        self.assertTrue(ok)
        self.assertEqual(task.options["ports"], "56")


if __name__ == "__main__":
    unittest.main()
