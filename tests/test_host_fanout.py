"""Host fan-out: hosts that recon discovers get scanned, every decision is logged, nothing is capped.

The engine and planner are fakes that record what they were asked to run; the memory store, scope gate,
event bus and the AgentLoop code under test are real.
"""
from __future__ import annotations

import asyncio
import unittest
from types import SimpleNamespace

from redops.core import host_fanout
from redops.core.agent_loop import AgentLoop
from redops.core.event_bus import EventBus
from redops.core.events import HOST_FANOUT
from redops.core.scope_gate import ScopeDefinition, ScopeGate
from redops.kernel.facts import FactStore
from redops.models.finding import Finding

ENG = "eng-1"
APEX = "example.com"


def _sub(host: str, tool: str = "subfinder") -> Finding:
    return Finding(engagement_id=ENG, phase="recon", title=host, type="subdomain", target=host,
                   evidence={"type": "subdomain", "value": host}, producing_tool=tool)


def _dns(host: str, ips: list[str]) -> Finding:
    return Finding(engagement_id=ENG, phase="recon", title=host, type="dns_resolution", target=host,
                   evidence={"type": "dns_resolution", "value": host, "resolved": ips}, producing_tool="dnsx")


def _port(host: str, port: int, service: str = "http") -> Finding:
    return Finding(engagement_id=ENG, phase="scanning", title=f"{host}:{port}", type="open_port", target=host,
                   port=port, evidence={"type": "open_port", "value": host, "port": port, "service": service})


def _path(host: str, path: str = "/admin") -> Finding:
    return Finding(engagement_id=ENG, phase="scanning", title=path, type="web_path", target=f"http://{host}{path}",
                   evidence={"url": f"http://{host}{path}"})


class FakePlanner:
    def make_task(self, capability, engagement, target_type, **kw):
        return SimpleNamespace(capability=capability.id, target=kw["target"], overrides=kw["overrides"],
                               target_type=target_type)


class FakeEngine:
    """Records every task. ``script`` maps (capability, host) to a status and findings."""

    def __init__(self, scope_gate, script=None) -> None:
        self.scope_gate = scope_gate
        self.tasks: list = []
        self.audits: list[tuple[str, dict]] = []
        self.script = script or {}

    async def execute_task(self, task):
        self.tasks.append(task)
        status, findings = self.script.get((task.capability, task.target), ("success", []))
        return SimpleNamespace(status=status, findings=list(findings), error="" if status == "success" else "boom")

    def audit(self, event, **fields):
        self.audits.append((event, fields))
        return True


OBJECTIVE = SimpleNamespace(
    id="obj-surface", description="Fully enumerate web-facing attack surface",
    capabilities=["subdomain_enum", "dns_resolution", "port_scan", "web_path_discovery", "web_param_discovery"])
ENGAGEMENT = SimpleNamespace(target=APEX, id=ENG)


class TestPlannerTarget(unittest.TestCase):
    def make(self, cap_id, **kw):
        from redops.core.capability_registry import get_capability
        from redops.core.planner import Planner
        memory = FactStore()
        memory.write_finding(_port("example.com", 80))        # the apex's own port
        planner = Planner(plugin_registry=None, memory_manager=memory)
        return planner.make_task(get_capability(cap_id), ENGAGEMENT, "domain", engagement_id=ENG, **kw)

    def test_target_and_overrides_replace_the_engagement_values(self):
        task = self.make("web_path_discovery", target="app.example.com", overrides={"ports": [8080]})
        self.assertEqual((task.target, task.options["ports"]), ("app.example.com", [8080]))
        self.assertEqual(task.options["engagement_id"], ENG)   # still trusted, never an override

    def test_default_target_is_the_engagement_target(self):
        task = self.make("web_path_discovery")
        self.assertEqual((task.target, task.options["ports"]), (APEX, [80]))

    def test_http_probe_defaults_to_every_open_port(self):
        self.assertEqual(self.make("http_probe").options["ports"], [80])


class FanoutCase(unittest.TestCase):
    def build(self, script=None, scope=None, findings=(), completed=("port_scan", "dns_resolution")):
        EventBus.reset()
        scope = scope or ScopeDefinition(domains=[APEX], denied_domains=["internal.example.com"],
                                         denied_cidr_ranges=["10.9.0.0/16"])
        self.bus = EventBus()
        self.events: list = []
        self.bus.subscribe(HOST_FANOUT, self.events.append)
        self.memory = FactStore()
        for f in findings:
            self.memory.write_finding(f)
        for cap in completed:
            self.memory.record_capability_run(cap, ENG, "success")
        self.engine = FakeEngine(ScopeGate(scope, enforce_ports=False), script)
        self.loop = AgentLoop(FakePlanner(), self.engine, self.memory, self.bus, SimpleNamespace(), orchestrator=None)
        self.unrun: list = []

    def run_fanout(self, objective=OBJECTIVE, target_type="domain"):
        asyncio.run(self.loop._fan_out_hosts(ENGAGEMENT, ENG, target_type, self.unrun, objective=objective))

    def ran(self) -> list[tuple[str, str]]:
        return [(t.capability, t.target) for t in self.engine.tasks]


class TestDiscovery(unittest.TestCase):
    def test_hosts_from_subdomain_and_dns_findings_without_the_apex(self):
        hosts = host_fanout.discover_hosts(
            [_sub("A.example.com."), _dns("a.example.com", ["1.2.3.4"]), _sub(APEX), _sub("not a host")], APEX)
        self.assertEqual(list(hosts), ["a.example.com"])
        self.assertEqual(hosts["a.example.com"]["resolved"], ["1.2.3.4"])
        self.assertEqual(sorted(hosts["a.example.com"]["sources"]), ["dnsx", "subfinder"])

    def test_dns_with_no_address_is_distinct_from_no_dns_result(self):
        hosts = host_fanout.discover_hosts([_sub("a.example.com"), _dns("b.example.com", [])], APEX)
        self.assertIsNone(hosts["a.example.com"]["resolved"])
        self.assertEqual(hosts["b.example.com"]["resolved"], [])


class TestFanout(FanoutCase):
    def test_every_resolving_in_scope_host_is_scanned_with_no_cap(self):
        names = [f"h{i}.example.com" for i in range(30)]
        self.build(findings=[_dns(n, ["1.2.3.4"]) for n in names])
        self.run_fanout()
        scanned = [t for c, t in self.ran() if c == "port_scan"]
        self.assertEqual(scanned, sorted(names))   # all 30, in a stable order

    def test_web_steps_use_only_that_hosts_ports_and_paths(self):
        host = "app.example.com"
        script = {
            ("port_scan", host): ("success", [_port(host, 8080), _port(host, 22, "ssh")]),
            ("web_path_discovery", host): ("success", [_path(host)]),
        }
        self.build(script=script, findings=[_dns(host, ["1.2.3.4"])])
        self.run_fanout()
        by_cap = {t.capability: t for t in self.engine.tasks}
        self.assertEqual(by_cap["web_path_discovery"].overrides, {"ports": [8080]})
        self.assertEqual(by_cap["web_param_discovery"].overrides["urls"], [f"http://{host}/admin"])
        self.assertEqual(by_cap["web_param_discovery"].target_type, "domain")

    def test_no_http_port_skips_the_web_steps(self):
        host = "db.example.com"
        self.build(script={("port_scan", host): ("success", [_port(host, 5432, "postgresql")])},
                   findings=[_dns(host, ["1.2.3.4"])])
        self.run_fanout()
        self.assertEqual(self.ran(), [("port_scan", host)])

    def test_out_of_scope_denied_and_unresolved_hosts_are_never_scanned_but_all_are_logged(self):
        self.build(findings=[
            _dns("ok.example.com", ["1.2.3.4"]),
            _dns("internal.example.com", ["1.2.3.5"]),     # denied domain
            _dns("vpn.example.com", ["10.9.1.1"]),         # resolves into a denied range
            _dns("gone.example.com", []),                  # DNS found nothing
            _dns("evil.example.org", ["1.2.3.6"]),         # outside scope
        ])
        self.run_fanout()
        self.assertEqual({t for _, t in self.ran()}, {"ok.example.com"})
        decisions = {e.payload["host"]: e.payload for e in self.events}
        self.assertEqual(set(decisions), {"ok.example.com", "internal.example.com", "vpn.example.com",
                                          "gone.example.com", "evil.example.org"})
        self.assertEqual(decisions["ok.example.com"]["decision"], "scheduled")
        self.assertIn("denied", decisions["internal.example.com"]["reason"])
        self.assertIn("10.9.1.1", decisions["vpn.example.com"]["reason"])
        self.assertIn("no address", decisions["gone.example.com"]["reason"])
        self.assertIn("outside", decisions["evil.example.org"]["reason"])
        # Each decision is also an audit record.
        self.assertEqual(len(self.engine.audits), 5)
        self.assertTrue(all(name == "host_fanout" for name, _ in self.engine.audits))
        # Scope-related skips are kept as findings so the report can list them.
        kept = {f.target for f in self.memory.get_findings(engagement_id=ENG, filters={"type": "out_of_scope_host"})}
        self.assertEqual(kept, {"internal.example.com", "vpn.example.com", "evil.example.org"})

    def test_runs_once_per_objective_and_never_rescans_a_host(self):
        self.build(findings=[_dns("a.example.com", ["1.2.3.4"])])
        self.run_fanout()
        first = len(self.engine.tasks)
        self.run_fanout()
        self.assertEqual(len(self.engine.tasks), first)
        later = SimpleNamespace(id="obj-2", description="again", capabilities=["port_scan"])
        self.run_fanout(objective=later)
        self.assertEqual(len(self.engine.tasks), first)   # host already scanned

    def test_a_failed_port_scan_is_reported_and_stops_that_host_only(self):
        script = {("port_scan", "a.example.com"): ("tool_error", [])}
        self.build(script=script, findings=[_dns("a.example.com", ["1.2.3.4"]), _dns("b.example.com", ["1.2.3.5"])])
        self.run_fanout()
        self.assertEqual([t for c, t in self.ran() if c == "port_scan"], ["a.example.com", "b.example.com"])
        self.assertEqual(len(self.unrun), 1)
        self.assertEqual(self.unrun[0]["capability"], "port_scan on a.example.com")
        self.assertIn("tool_error", self.unrun[0]["reason"])

    def test_nothing_happens_without_a_completed_apex_port_scan_or_for_non_domains(self):
        self.build(findings=[_dns("a.example.com", ["1.2.3.4"])], completed=("dns_resolution",))
        self.run_fanout()
        self.assertEqual(self.ran(), [])
        self.build(findings=[_dns("a.example.com", ["1.2.3.4"])])
        self.run_fanout(target_type="ip")
        self.assertEqual(self.ran(), [])

    def test_objective_without_port_scan_does_not_fan_out(self):
        self.build(findings=[_dns("a.example.com", ["1.2.3.4"])])
        self.run_fanout(objective=SimpleNamespace(id="o", description="d", capabilities=["vuln_scan"]))
        self.assertEqual(self.ran(), [])


if __name__ == "__main__":
    unittest.main()
