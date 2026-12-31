"""Step 2 of the extensibility plan: YAML tool manifests become registered adapters."""
import sys
import textwrap
from pathlib import Path

import pytest

from redops.core.plugin_registry import PluginRegistry
from redops.core.tool_discovery import KNOWN_TOOLS
from redops.tools import loader
from redops.tools.generic_adapter import OptionValueError
from redops.tools.manifest import ManifestError, parse_manifest
from redops.tools.template import TemplateError, compile_template, render

BUILTIN_SUBFINDER = Path(loader.BUILTIN_DIR) / "subfinder.yaml"


# ── template language ──────────────────────────────────────────────────────

def test_template_paths_fallbacks_filters_and_types():
    record = {"info": {"severity": "HIGH", "tags": ["a", "b"], "score": "7.5"}, "host": "h"}
    assert render(compile_template("{info.severity:lower}"), record) == "high"
    assert render(compile_template("{missing|host}"), record) == "h"
    assert render(compile_template("{missing|'dflt'}"), record) == "dflt"
    assert render(compile_template("{info.tags}"), record) == ["a", "b"]          # whole token keeps its type
    assert render(compile_template("{info.score:float}"), record) == 7.5
    assert render(compile_template("{nope:float}"), record) == 0.0
    assert render(compile_template("{nope:list}"), record) == []
    assert render(compile_template("x {info.tags} y"), record) == "x a,b y"
    assert render(compile_template("{$}"), {"$": record}) == record


@pytest.mark.parametrize("bad", ["{a:nope}", "{a b}", "{__import__('os')}", "{a.b(}", "{a", "a}"])
def test_template_rejects_anything_that_is_not_a_path_or_literal(bad):
    with pytest.raises(TemplateError):
        compile_template(bad)


# ── manifest validation ────────────────────────────────────────────────────

def _manifest(**changes):
    data = {
        "schema": 1, "id": "demo", "capability": "subdomain_enum", "binary": "demo", "risk": "LOW",
        "command": ["demo", "-d", "{target}"],
        "output": {"format": "lines", "finding": {"type": "subdomain", "target": "{line}", "title": "{line}"}},
    }
    data.update(changes)
    return data


def test_valid_manifest_parses_and_risk_defaults_to_high():
    data = _manifest()
    del data["risk"]
    assert parse_manifest(data, "demo.yaml").risk == "HIGH"


@pytest.mark.parametrize("changes, message", [
    ({"schema": 2}, "schema"),
    ({"id": "Bad-Id"}, "id"),
    ({"capability": "no_such_capability"}, "unknown capability"),
    ({"phase": "exploitation"}, "does not match"),
    ({"binary": "/usr/bin/demo"}, "bare program name"),
    ({"binary": "demo tool"}, "bare program name"),
    ({"surprise": 1}, "unknown field"),
    ({"risk": "SAFE"}, "risk"),
    ({"timeout_seconds": 0}, "timeout"),
    ({"command": ["other", "{target}"]}, "first 'command' item"),
    ({"command": ["demo", "{scope}"]}, "not available"),
    ({"command": ["demo", "{options.ports}"]}, "not declared"),
    ({"options": {"nonsense": {}}}, "accepts"),
    ({"output": {"format": "yaml", "finding": {"type": "a", "target": "b", "title": "c"}}}, "not supported"),
    ({"output": {"format": "lines", "file": True,
                 "finding": {"type": "a", "target": "b", "title": "c"}}}, "output_file"),
    ({"output": {"format": "lines", "finding": {"type": "a", "target": "b"}}}, "title"),
])
def test_invalid_manifests_are_rejected_with_a_reason(changes, message):
    with pytest.raises(ManifestError, match=message):
        parse_manifest(_manifest(**changes), "demo.yaml")


def test_option_must_belong_to_the_capability():
    data = _manifest(capability="port_scan", phase="scanning",
                     options={"ports": {"default": "1-100"}}, command=["demo", "{target}", "{options.ports}"])
    assert parse_manifest(data, "demo.yaml").options["ports"].default == "1-100"


# ── the built-in subfinder manifest matches the adapter it replaced ───────

SUBFINDER_RAW = "A.Example.com\n\n  b.example.com \nA.example.com\n"


def _subfinder():
    from redops.adapters.recon.subfinder import SubfinderAdapter
    adapter = SubfinderAdapter()
    adapter._tool_version = "v2.6.0"
    return adapter


def test_subfinder_manifest_reproduces_the_old_adapter_output():
    adapter = _subfinder()
    findings = adapter.produce_findings(adapter.normalize(adapter.parse(SUBFINDER_RAW)), "eng-1")
    assert [f.target for f in findings] == ["a.example.com", "b.example.com", "a.example.com"]
    first = findings[0]
    assert (first.title, first.severity, first.type, first.phase) == ("a.example.com", "info", "subdomain", "recon")
    assert first.description == "Subdomain discovered by subfinder"
    assert first.evidence == {"type": "subdomain", "value": "a.example.com", "confidence": "MEDIUM"}
    assert (first.producing_tool, first.tool_version, first.producing_module) == ("subfinder", "v2.6.0", "recon")
    # byte-identical provenance hashes to the Python adapter this manifest replaced
    assert [f.raw_output_hash for f in findings] == [
        "0e44b07dd343ec8461bcd527029161b433f6244e32a64e262bf121e29b0409c3",
        "c7de0bb2e06c83abd7781330f909335f5e9c73ae5d50a06acb323a58ea75ad52",
        "0e44b07dd343ec8461bcd527029161b433f6244e32a64e262bf121e29b0409c3",
    ]


def test_subfinder_is_registered_and_discoverable():
    import redops.adapters.registry  # noqa: F401
    meta = PluginRegistry.get_instance().get_metadata("subfinder")
    assert meta.capabilities == ["subdomain_enum"] and meta.risk_level == "LOW"
    assert KNOWN_TOOLS["subfinder"].binary == "subfinder"
    assert KNOWN_TOOLS["subfinder"].version_flag == ["-version"]


def test_subfinder_command_is_an_argv_list_without_a_shell():
    adapter = _subfinder()
    adapter._output_path = Path("/tmp/out.txt")
    argv = adapter._argv({"target": "example.com; rm -rf /", "output_file": "/tmp/out.txt", "options": {}})
    assert argv == ["subfinder", "-d", "example.com; rm -rf /", "-silent", "-o", "/tmp/out.txt"]


# ── operator manifests and a real run ──────────────────────────────────────

OPERATOR_TOOL = textwrap.dedent("""\
    schema: 1
    id: echo_probe
    capability: web_path_discovery
    description: test tool that prints paths
    binary: {binary}
    risk: LOW
    options:
      wordlist: {{default: common}}
      port: {{}}
    command:
      - {binary}
      - -c
      - "import sys; print(sys.argv[1], sys.argv[2])"
      - "{{target}}"
      - "{{options.wordlist}}"
      - ["--port", "{{options.port}}"]
    output:
      format: lines
      finding:
        type: web_path
        target: "{{line}}"
        title: "{{line}}"
        severity: info
        evidence: {{raw_line: "{{line}}"}}
""")


def _write_operator_tool(directory: Path, name="echo_probe.yaml") -> Path:
    path = directory / name
    path.write_text(OPERATOR_TOOL.format(binary=Path(sys.executable).name), encoding="utf-8")
    return path


def test_operator_manifest_is_loaded_and_registered_for_its_capability(tmp_path):
    _write_operator_tool(tmp_path)
    registry = PluginRegistry()
    report = loader.load_all(registry, operator_dir=tmp_path)
    assert "echo_probe" in report.loaded and not report.errors
    adapter = registry.resolve("web_path_discovery", tool_id="echo_probe")
    assert adapter is not None and adapter.name == "echo_probe"
    assert registry.get_metadata("echo_probe").risk_level == "LOW"
    assert KNOWN_TOOLS["echo_probe"].binary == Path(sys.executable).name
    KNOWN_TOOLS.pop("echo_probe", None)


def test_generic_adapter_runs_a_real_command_end_to_end(tmp_path):
    _write_operator_tool(tmp_path)
    registry = PluginRegistry()
    loader.load_all(registry, operator_dir=tmp_path)
    adapter = registry.resolve("web_path_discovery", tool_id="echo_probe")
    adapter.reset_report()
    proc = adapter.execute("app.test", {"engagement_id": "eng-1", "port": 8080})
    raw = adapter.capture_stdout(proc)
    findings = adapter.produce_findings(adapter.normalize(adapter.parse(raw)), "eng-1")
    assert proc.returncode == 0
    assert findings[0].target == "app.test common"        # target and the default option reached argv
    assert findings[0].evidence == {"raw_line": "app.test common"}
    KNOWN_TOOLS.pop("echo_probe", None)


def test_option_values_cannot_inject_flags_or_break_the_pattern(tmp_path):
    _write_operator_tool(tmp_path)
    registry = PluginRegistry()
    loader.load_all(registry, operator_dir=tmp_path)
    adapter = registry.resolve("web_path_discovery", tool_id="echo_probe")
    with pytest.raises(OptionValueError, match="flag"):
        adapter.execute("app.test", {"wordlist": "--output=/etc/passwd"})
    with pytest.raises(OptionValueError, match="unusable"):
        adapter.execute("app.test", {"wordlist": "a\nb"})
    KNOWN_TOOLS.pop("echo_probe", None)


def test_optional_command_group_is_dropped_when_its_option_is_unset(tmp_path):
    _write_operator_tool(tmp_path)
    registry = PluginRegistry()
    loader.load_all(registry, operator_dir=tmp_path)
    adapter = registry.resolve("web_path_discovery", tool_id="echo_probe")
    base = {"target": "t", "output_file": "", "options": adapter._option_values({})}
    assert "--port" not in adapter._argv(base)
    with_port = {**base, "options": adapter._option_values({"port": 8080})}
    assert adapter._argv(with_port)[-2:] == ["--port", "8080"]
    KNOWN_TOOLS.pop("echo_probe", None)


def test_a_broken_operator_manifest_is_reported_and_does_not_stop_the_others(tmp_path):
    _write_operator_tool(tmp_path, "good.yaml")
    (tmp_path / "broken.yaml").write_text("schema: 1\nid: [unclosed", encoding="utf-8")
    (tmp_path / "wrong.yaml").write_text("schema: 1\nid: other\ncapability: nope\n", encoding="utf-8")
    registry = PluginRegistry()
    report = loader.load_all(registry, operator_dir=tmp_path)
    assert report.loaded.count("echo_probe") == 1
    assert {Path(p).name for p, _ in report.errors} == {"broken.yaml", "wrong.yaml"}
    KNOWN_TOOLS.pop("echo_probe", None)


def test_an_operator_manifest_cannot_replace_a_registered_tool(tmp_path):
    (tmp_path / "subfinder.yaml").write_text(BUILTIN_SUBFINDER.read_text(encoding="utf-8")
                                              .replace("risk: LOW", "risk: HIGH"), encoding="utf-8")
    registry = PluginRegistry()
    report = loader.load_all(registry, operator_dir=tmp_path)
    assert registry.get_metadata("subfinder").risk_level == "LOW"
    assert any("already registered" in message for _, message in report.errors)


def test_loading_twice_registers_each_tool_once(tmp_path):
    registry = PluginRegistry()
    loader.load_all(registry, operator_dir=tmp_path)
    loader.load_all(registry, operator_dir=tmp_path)
    assert len(registry._registry["subdomain_enum"]) == 1


def test_default_operator_directory_honours_the_override(monkeypatch, tmp_path):
    monkeypatch.setenv("REDOPS_TOOLS_DIR", str(tmp_path))
    assert loader.operator_tools_dir() == tmp_path
    monkeypatch.delenv("REDOPS_TOOLS_DIR")
    assert loader.operator_tools_dir() == Path.home() / ".redops" / "tools"


def test_manifest_is_shipped_with_the_package():
    text = Path(__file__).resolve().parents[1].joinpath("pyproject.toml").read_text(encoding="utf-8")
    assert '"tools/*.yaml"' in text
