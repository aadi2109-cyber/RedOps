"""
Regression coverage for the invariant PluginRegistry.resolve() depends on:
"only resolve installed tools" (see redops/core/plugin_registry.py). That invariant
is enforced entirely by Orchestrator copying ToolDiscovery.scan() results into
PluginRegistry via set_installed() (see redops/orchestrator/__init__.py). scan()
only probes tool_ids present in KNOWN_TOOLS — any adapter with a real binary that
is missing from KNOWN_TOOLS silently keeps ToolMetadata's installed=True default
forever, so PluginRegistry hands its capability to an adapter whose binary may not
exist at all (this is exactly what happened with dalfox before it was added here).
"""
import shutil
import subprocess
import unittest
from unittest import mock

import redops.adapters.registry as adapter_registry  # noqa: F401  (self-registers adapters)
from redops.core.plugin_registry import PluginRegistry
from redops.core.tool_discovery import KNOWN_TOOLS, ToolDiscovery

# Adapters whose `execute`/`prepare` never shell out to a real binary (pure Python or
# HTTP-only); these are legitimately absent from KNOWN_TOOLS and always "installed".
_NO_BINARY_TOOL_IDS = {
    "nvd_cve", "form_crawler", "owasp_checker", "traffic_analyzer", "asset_analyzer",
    "custom_request", "credential_check", "ssrf_probe", "cmdi_probe",
}


class TestKnownToolsCoverage(unittest.TestCase):
    def test_every_registered_tool_is_either_known_or_declared_binary_free(self):
        """Every tool_id PluginRegistry knows about must either have a KNOWN_TOOLS entry
        (so ToolDiscovery actually probes it) or be explicitly declared binary-free above.
        Otherwise its `installed` flag can never be corrected away from the default True,
        exactly the bug that let dalfox get resolved with no binary present."""
        registry = PluginRegistry.get_instance()
        missing = [
            tool_id for tool_id in registry._by_tool_id
            if tool_id not in KNOWN_TOOLS and tool_id not in _NO_BINARY_TOOL_IDS
        ]
        self.assertEqual(
            missing, [],
            f"tool_id(s) {missing} have no KNOWN_TOOLS entry and are not declared "
            "binary-free: ToolDiscovery will never mark them not-installed, so "
            "PluginRegistry.resolve() can hand them out even with no binary present.",
        )

    def test_dalfox_naabu_gobuster_gau_katana_are_probed(self):
        for tool_id in ("dalfox", "naabu", "gobuster", "gau", "katana"):
            self.assertIn(tool_id, KNOWN_TOOLS)
            self.assertTrue(KNOWN_TOOLS[tool_id].binary)


class TestScanReflectsBinaryAbsence(unittest.TestCase):
    def test_missing_binary_is_reported_not_installed(self):
        with mock.patch.object(shutil, "which", return_value=None), \
             mock.patch("redops.toolchain.installer.ensure_tool_path"):
            presence = ToolDiscovery().scan()
        self.assertFalse(presence["dalfox"].installed)
        self.assertFalse(presence["naabu"].installed)

    def test_present_binary_with_good_version_probe_is_installed(self):
        def fake_which(binary):
            return f"/usr/bin/{binary}" if binary == "dalfox" else None

        def fake_run(cmd, **kw):
            return subprocess.CompletedProcess(cmd, 0, "v3.4.1", "")

        with mock.patch.object(shutil, "which", side_effect=fake_which), \
             mock.patch.object(subprocess, "run", side_effect=fake_run), \
             mock.patch("redops.toolchain.installer.ensure_tool_path"):
            presence = ToolDiscovery().scan()
        self.assertTrue(presence["dalfox"].installed)
        self.assertFalse(presence["naabu"].installed)


if __name__ == "__main__":
    unittest.main()
