"""Ticket 02: the policy decision covers the *effective* destination port.

An omitted port must not bypass a non-empty allowed_ports list, URL default
ports are explicit (http=80, https=443), and the Planner and CyberAgent paths
(which build tasks the same way and share the engine) get identical outcomes.
"""
from __future__ import annotations

import asyncio
import unittest
from types import SimpleNamespace as NS

from redops.core.capability_registry import CAPABILITY_REGISTRY
from redops.core.event_bus import EventBus
from redops.core.execution_engine import ExecutionEngine
from redops.core.planner import Task
from redops.core.policy import PolicyEngine
from redops.core.scope_gate import ScopeDefinition, ScopeGate, ScopeViolation, effective_port


def _policy(allowed):
    gate = ScopeGate(ScopeDefinition(domains=["app.test"], cidr_ranges=["10.0.0.0/24"],
                                     allowed_ports=allowed), enforce_ports=True)
    return PolicyEngine(scope_gate=gate)


def _task(capability="web_path_discovery", target="app.test", **options):
    return NS(capability=capability, target=target, options=options)


class TestEffectivePort(unittest.TestCase):
    def test_scheme_defaults(self):
        self.assertEqual(effective_port("http", None), 80)
        self.assertEqual(effective_port("HTTPS", None), 443)
        self.assertEqual(effective_port("http", 8080), 8080)
        self.assertIsNone(effective_port("target", None))
        self.assertIsNone(effective_port("ssh", None))


class TestScopeGatePorts(unittest.TestCase):
    def setUp(self):
        self.gate = ScopeGate(ScopeDefinition(domains=["app.test"], allowed_ports=[8080]))

    def test_url_without_port_is_checked_at_its_default(self):
        with self.assertRaises(ScopeViolation):
            self.gate.check("http://app.test/")
        with self.assertRaises(ScopeViolation):
            self.gate.check("https://app.test/")

    def test_explicit_port(self):
        self.assertTrue(self.gate.check("http://app.test:8080/"))
        with self.assertRaises(ScopeViolation):
            self.gate.check("http://app.test:8081/")

    def test_bare_host_has_no_port_to_check(self):
        self.assertTrue(self.gate.check("app.test"))

    def test_malformed_port_is_a_violation(self):
        for target in ("http://app.test:99999/", "http://app.test:abc/", "app.test:-1"):
            with self.assertRaises(ScopeViolation, msg=target):
                self.gate.check(target)

    def test_no_allowlist_means_no_port_restriction(self):
        gate = ScopeGate(ScopeDefinition(domains=["app.test"]))
        self.assertTrue(gate.check("http://app.test:31337/"))

    def test_ipv6_and_cidr_targets(self):
        gate = ScopeGate(ScopeDefinition(cidr_ranges=["10.0.0.0/24", "::1/128"]))
        self.assertTrue(gate.check("::1"))
        self.assertTrue(gate.check("10.0.0.0/25"))
        with self.assertRaises(ScopeViolation):
            gate.check("10.0.0.0/8")  # wider than the authorized range


class TestPolicyEffectivePorts(unittest.TestCase):
    def test_no_port_is_rejected_when_default_port_unauthorized(self):
        ok, reason = _policy([8080])._enforce_ports(_task(), "web_path_discovery")
        self.assertFalse(ok)
        self.assertIn("effective port 80", reason)

    def test_no_port_passes_and_is_pinned_when_default_authorized(self):
        task = _task()
        ok, reason = _policy([80, 443])._enforce_ports(task, "web_path_discovery")
        self.assertTrue(ok, reason)
        self.assertEqual(task.options["port"], 80)  # adapter can't choose another

    def test_explicit_ports(self):
        policy = _policy([8080])
        self.assertTrue(policy._enforce_ports(_task(port=8080), "web_path_discovery")[0])
        self.assertFalse(policy._enforce_ports(_task(port=80), "web_path_discovery")[0])
        self.assertFalse(policy._enforce_ports(_task(port="abc"), "web_path_discovery")[0])

    def test_port_lists_are_filtered_and_empty_list_is_not_a_bypass(self):
        policy = _policy([8080])
        task = _task(ports=[80, 8080])
        self.assertTrue(policy._enforce_ports(task, "web_path_discovery")[0])
        self.assertEqual(task.options["ports"], [8080])
        self.assertFalse(policy._enforce_ports(_task(ports=[80, 443]), "web_path_discovery")[0])
        empty = _task(ports=[])
        self.assertFalse(policy._enforce_ports(empty, "web_path_discovery")[0])  # falls back to default 80

    def test_string_ports_are_not_read_per_character(self):
        task = _task(ports="8080,443")
        self.assertTrue(_policy([8080])._enforce_ports(task, "web_path_discovery")[0])
        self.assertEqual(task.options["ports"], [8080])
        self.assertFalse(_policy([8080])._enforce_ports(_task(ports="80,x"), "web_path_discovery")[0])

    def test_url_target_uses_its_own_port(self):
        policy = _policy([443])
        self.assertTrue(policy._enforce_ports(_task(target="https://app.test/"), "web_path_discovery")[0])
        self.assertFalse(policy._enforce_ports(_task(target="http://app.test/"), "web_path_discovery")[0])
        task = _task(target="http://app.test:443/")
        self.assertTrue(policy._enforce_ports(task, "web_path_discovery")[0])
        self.assertFalse(policy._enforce_ports(_task(target="http://app.test:99999/"), "web_path_discovery")[0])

    def test_every_http_capability_declares_its_default_port(self):
        for cap_id in ("web_path_discovery", "web_param_discovery", "vuln_scan", "web_vuln_scan", "exploitation"):
            self.assertEqual(CAPABILITY_REGISTRY[cap_id].default_port, 80, cap_id)
        for cap_id in ("subdomain_enum", "dns_resolution", "cve_correlation", "port_scan"):
            self.assertIsNone(CAPABILITY_REGISTRY[cap_id].default_port, cap_id)

    def test_capability_without_a_port_is_unaffected(self):
        task = _task("subdomain_enum", target="app.test")
        self.assertTrue(_policy([8080])._enforce_ports(task, "subdomain_enum")[0])
        self.assertNotIn("port", task.options)


class TestPlannerAndAgentParity(unittest.TestCase):
    """Both paths build a Task and submit it to the same engine entry point."""

    def _run(self, task):
        EventBus.reset()
        gate = ScopeGate(ScopeDefinition(domains=["app.test"], allowed_ports=[8080]))
        engine = ExecutionEngine(gate, NS(resolve=lambda *a: None), EventBus.get_instance())
        return asyncio.run(engine.execute_task(task))

    def test_same_task_same_outcome(self):
        def make(source):
            return Task(capability="web_path_discovery", target="app.test", phase="scanning",
                        engagement_id=f"eng-{source}", options={})
        planner, agent = self._run(make("planner")), self._run(make("agent"))
        self.assertEqual(planner.status, agent.status)
        self.assertEqual(planner.status, "scope_blocked")
        self.assertEqual(planner.error, agent.error)
        self.assertIn("effective port 80", planner.error)


if __name__ == "__main__":
    unittest.main()
