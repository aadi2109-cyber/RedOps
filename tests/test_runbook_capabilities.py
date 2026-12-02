"""Runbook objective chains must be runnable: every capability they name has an
installed-capable adapter, and web_vuln_scan's prerequisite is in the same chain."""
from __future__ import annotations

import unittest

import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

import redops.adapters.registry  # noqa: F401  (registers adapters)
from redops.adapters.scanning.nmap_discovery import NmapDiscoveryAdapter
from redops.core.capability_registry import CAPABILITY_REGISTRY
from redops.core.plugin_registry import PluginRegistry
from redops.runbooks.library import OBJECTIVE_TEMPLATE_MAP

_NMAP_SN_XML = """<nmaprun>
<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<hostnames><hostname name="web.lan"/></hostnames></host>
<host><status state="down"/><address addr="10.0.0.6" addrtype="ipv4"/></host>
<host><status state="up"/><address addr="10.0.0.7" addrtype="ipv4"/></host>
</nmaprun>"""


class TestSurfaceChains(unittest.TestCase):
    def test_web_vuln_scan_prerequisite_is_in_the_chain(self):
        for runbook in ("web-surface", "api-audit"):
            for target_type, objectives in OBJECTIVE_TEMPLATE_MAP[runbook].items():
                caps = {c for o in objectives for c in o.capabilities}
                if "web_vuln_scan" in caps and target_type != "cidr":
                    self.assertIn("web_param_discovery", caps, f"{runbook}/{target_type}")

    def test_every_chain_capability_has_a_registered_adapter_except_known_gaps(self):
        registry = PluginRegistry.get_instance()
        known_missing = {"post_exploitation"}
        for runbook, by_type in OBJECTIVE_TEMPLATE_MAP.items():
            for objectives in by_type.values():
                for obj in objectives:
                    for cap in obj.capabilities:
                        self.assertIn(cap, CAPABILITY_REGISTRY)
                        if cap in known_missing:
                            continue
                        self.assertTrue(registry.resolve(cap, "NORMAL") is not None
                                        or cap in registry.list_capabilities(installed_only=False),
                                        f"{runbook}: no adapter for {cap}")


class TestHostDiscoveryAdapter(unittest.TestCase):
    def test_parses_only_up_hosts_into_live_host_findings(self):
        a = NmapDiscoveryAdapter()
        parsed = a.parse(_NMAP_SN_XML)
        self.assertEqual([h["ip"] for h in parsed], ["10.0.0.5", "10.0.0.7"])
        findings = a.produce_findings(a.normalize(parsed), "eng-1")
        self.assertEqual([f.type for f in findings], ["live_host", "live_host"])
        self.assertEqual(findings[0].target, "web.lan")
        self.assertEqual(findings[1].target, "10.0.0.7")

    def test_garbage_xml_is_a_visible_parse_failure(self):
        a = NmapDiscoveryAdapter()
        self.assertEqual(a.parse("<nmaprun><host>"), [])
        self.assertEqual(a.report.failed, 1)


if __name__ == "__main__":
    unittest.main()
