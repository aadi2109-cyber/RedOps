"""The shipped examples stay valid: every example workflow loads, and the example tool manifest registers as a
second tool for its capability."""
from __future__ import annotations

from pathlib import Path

import pytest

from redops.core.plugin_registry import PluginRegistry
from redops.core.tool_discovery import KNOWN_TOOLS
from redops.tools import loader
from redops.workflows.loader import load_file

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = sorted((ROOT / "redops" / "workflows" / "examples").glob("*.yaml"))
TOOLS = ROOT / "redops" / "tools" / "examples"


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_every_example_workflow_validates_against_the_real_registries(path):
    wf = load_file(path)
    assert wf.id == path.stem and 0 < wf.max_runs <= 500


def test_there_are_at_least_three_example_workflows():
    assert {p.stem for p in WORKFLOWS} >= {"web-recon", "subdomain-to-web", "vuln-triage", "sqli-hunt"}


def test_the_example_tool_registers_as_a_second_subdomain_tool_that_can_be_pinned():
    registry = PluginRegistry()
    loader.load_all(registry, operator_dir=TOOLS)
    try:
        builtin = registry.get_metadata("subfinder")
        sample = registry.get_metadata("assetfinder")
        assert builtin is not None and sample is not None and sample.capabilities == ["subdomain_enum"]
        for meta in (builtin, sample):
            meta.installed = True
        assert [m.tool_id for m in registry.tools_for("subdomain_enum")][:2] == ["subfinder", "assetfinder"]
        adapter = registry.resolve("subdomain_enum", tool_id="assetfinder")
        assert adapter is not None
        adapter.reset_report()
        raw = "A.Example.com\nb.example.com\n\n"
        findings = adapter.produce_findings(adapter.normalize(adapter.parse(raw)), "eng-1")
        assert [f.target for f in findings] == ["a.example.com", "b.example.com"]
        assert adapter._argv({"target": "example.com", "output_file": "", "options": {}}) == [
            "assetfinder", "--subs-only", "example.com"]
    finally:
        KNOWN_TOOLS.pop("assetfinder", None)
