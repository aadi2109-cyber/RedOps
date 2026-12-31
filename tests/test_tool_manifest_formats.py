"""Follow-up D: tool manifests can read regex and XML output and run several commands in order."""
from __future__ import annotations

import sys
import textwrap
from pathlib import Path

import pytest

from redops.core.plugin_registry import PluginRegistry
from redops.core.tool_discovery import KNOWN_TOOLS
from redops.tools import loader
from redops.tools.manifest import MAX_STEPS, ManifestError, parse_manifest

PY = Path(sys.executable).name
EXAMPLES = Path(loader.BUILTIN_DIR) / "examples"


def base(**changes):
    data = {
        "schema": 1, "id": "demo", "capability": "web_path_discovery", "binary": "demo", "risk": "LOW",
        "command": ["demo", "{target}"],
        "output": {"format": "lines", "finding": {"type": "p", "target": "{line}", "title": "{line}"}},
    }
    data.update(changes)
    return data


def out(**o):
    return {"output": {"finding": {"type": "p", "target": "{path}", "title": "{path}"}, **o}}


def run_tool(tmp_path, yaml_text, tool_id, capability, options=None):
    (tmp_path / f"{tool_id}.yaml").write_text(textwrap.dedent(yaml_text), encoding="utf-8")
    registry = PluginRegistry()
    report = loader.load_all(registry, operator_dir=tmp_path)
    assert not report.errors, report.errors
    adapter = registry.resolve(capability, tool_id=tool_id)
    adapter.reset_report()
    try:
        proc = adapter.execute("app.test", {"engagement_id": "e1", **(options or {})})
        raw = adapter.capture_stdout(proc)
        findings = adapter.produce_findings(adapter.normalize(adapter.parse(raw)), "e1")
        return adapter, proc, findings
    finally:
        KNOWN_TOOLS.pop(tool_id, None)


# ── the shipped examples are valid ─────────────────────────────────────────

@pytest.mark.parametrize("name", ["gobuster_dir", "nmap_xml_ports", "subdomain_resolve"])
def test_the_example_manifests_load(name):
    manifest = loader.read_manifest(EXAMPLES / f"{name}.yaml")
    assert manifest.id and manifest.priority > 100          # none of them takes over from the built-in tool


# ── validation ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("changes, message", [
    (out(format="regex"), "needs a 'pattern'"),
    (out(format="regex", pattern="(?P<path>"), "valid regular expression"),
    (out(format="regex", pattern=r"\S+"), "named group"),
    (out(format="regex", pattern="(?P<path>(a+)+)"), "exponential"),
    (out(format="regex", pattern="(?P<path>" + "a" * 600 + ")"), "needs a 'pattern'"),
    (out(format="lines", pattern="(?P<path>a)"), "only for format regex"),
    (out(format="xml"), "needs 'records'"),
    (out(format="xml", records="*/port"), "needs 'records'"),
    (out(format="xml", records="../etc"), "needs 'records'"),
    (out(format="lines", records="a/b"), "only for format xml"),
])
def test_output_format_fields_are_checked(changes, message):
    with pytest.raises(ManifestError, match=message):
        parse_manifest(base(**changes), "demo.yaml")


def test_a_valid_regex_and_xml_manifest_parse():
    rx = parse_manifest(base(**out(format="regex", pattern=r"^(?P<path>/\S+) (?P<status>\d+)")), "d.yaml")
    assert rx.pattern is not None and set(rx.pattern.groupindex) == {"path", "status"}
    xm = parse_manifest(base(**out(format="xml", records="host/ports/port")), "d.yaml")
    assert xm.records == "host/ports/port"


@pytest.mark.parametrize("changes, message", [
    ({"steps": [{"command": ["demo", "a"]}]}, "exactly one of"),                    # both command and steps
    ({"command": None, "steps": []}, "1 to"),
    ({"command": None, "steps": "x"}, "1 to"),
    ({"command": None, "steps": [{"command": ["other", "a"]}]}, "binary"),
    ({"command": None, "steps": [{"command": ["demo"], "surprise": 1}]}, "unknown field"),
    ({"command": None, "steps": [{"nothing": 1}]}, "unknown field|needs a 'command'"),
    ({"command": None, "steps": [{"command": ["demo"], "timeout_seconds": 0}]}, "timeout_seconds"),
    ({"command": None, "steps": [{"command": ["demo"]}] * (MAX_STEPS + 1)}, "1 to"),
    ({"command": None, "steps": [{"command": ["demo", "{files.nope}"]}]}, "not declared under 'files'"),
    ({"files": {"Bad-Name": {}}}, "not valid"),
    ({"files": {"a": {"surprise": 1}}}, "unknown field"),
    ({"files": {"a": {"content": "{files.a}"}}}, "not available"),
    ({"files": {"a": {"content": "{options.nope}"}}}, "not declared"),
    ({"also_requires": ["/bin/sh"]}, "bare program names"),
    ({"also_requires": ["a", "b", "c", "d", "e"]}, "bare program names"),
])
def test_steps_files_and_extra_binaries_are_checked(changes, message):
    data = base()
    for key, value in changes.items():
        if value is None:
            data.pop(key, None)
        else:
            data[key] = value
    with pytest.raises(ManifestError, match=message):
        parse_manifest(data, "demo.yaml")


def test_output_from_must_name_a_declared_file():
    files = {"files": {"res": {}}, "command": ["demo", "{files.res}"]}
    ok = parse_manifest(base(**files, **out(format="lines", **{"from": "res"})), "d.yaml")
    assert ok.output_from == "res"
    assert parse_manifest(base(**files, **out(format="lines", **{"from": "stdout"})), "d.yaml").output_from == ""
    with pytest.raises(ManifestError, match="'from'"):
        parse_manifest(base(**out(format="lines", **{"from": "nope"})), "d.yaml")


def test_a_step_may_run_an_also_required_program_and_the_first_binary_is_still_required_alone():
    data = base(command=None, also_requires=["helper"], steps=[{"command": ["demo", "a"]}, {"command": ["helper", "b"]}])
    del data["command"]
    assert len(parse_manifest(data, "d.yaml").steps) == 2
    with pytest.raises(ManifestError, match="binary"):
        parse_manifest(base(command=["helper", "a"], also_requires=["helper"]), "d.yaml")


# ── regex output ───────────────────────────────────────────────────────────

def _adapter_for(manifest_data):
    from redops.tools.generic_adapter import build_adapter_class
    adapter = build_adapter_class(parse_manifest(manifest_data, "d.yaml"))()
    adapter.reset_report()
    adapter._tool_version = "1.0"
    return adapter


GOBUSTER_RAW = "\n".join([
    "/admin                (Status: 301) [Size: 312]",
    "/index.html           (Status: 200)",
    "Starting gobuster",
    "",
    "/ " + "x" * 5000 + " (Status: 200)",
])


def test_regex_output_makes_one_finding_per_matching_line_and_counts_the_rest():
    manifest = loader.read_manifest(EXAMPLES / "gobuster_dir.yaml")
    from redops.tools.generic_adapter import build_adapter_class
    adapter = build_adapter_class(manifest)()
    adapter.reset_report()
    adapter._tool_version = "3.6"
    findings = adapter.produce_findings(adapter.normalize(adapter.parse(GOBUSTER_RAW)), "e1")
    assert [(f.target, f.title) for f in findings] == [("/admin", "/admin (301)"), ("/index.html", "/index.html (200)")]
    assert findings[0].evidence == {"type": "web_path", "value": "/admin", "status": 301, "size": 312, "confidence": "MEDIUM"}
    assert findings[1].evidence["size"] == 0                         # a group that did not take part is empty
    assert any("did not match" in w for w in adapter.report.warnings)
    assert findings[0].producing_tool == "gobuster"


def test_regex_output_that_matches_nothing_is_reported_as_unusable_not_as_empty_success():
    manifest = loader.read_manifest(EXAMPLES / "gobuster_dir.yaml")
    from redops.tools.generic_adapter import build_adapter_class
    adapter = build_adapter_class(manifest)()
    adapter.reset_report()
    assert adapter.parse("error: something else\nanother line") == []
    assert adapter.report.failed == 1 and "matched no line" in adapter.report.errors[0].message


# ── XML output ─────────────────────────────────────────────────────────────

NMAP_XML = """<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun><host><address addr="10.0.0.5"/><ports>
  <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx"/></port>
  <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
  <port protocol="udp" portid="53"><state state="open"/></port>
</ports></host></nmaprun>"""


def test_xml_output_makes_one_record_per_element_with_attributes_and_children():
    manifest = loader.read_manifest(EXAMPLES / "nmap_xml_ports.yaml")
    from redops.tools.generic_adapter import build_adapter_class
    adapter = build_adapter_class(manifest)()
    adapter.reset_report()
    adapter._tool_version = "7.94"
    parsed = adapter.parse(NMAP_XML)
    assert [p["portid"] for p in parsed] == ["80", "22", "53"]
    assert parsed[0]["service"] == {"name": "http", "product": "nginx"} and parsed[0]["state"] == {"state": "open"}
    findings = adapter.produce_findings(adapter.normalize(parsed), "e1")
    assert [f.title for f in findings] == ["80/tcp open (http)", "22/tcp open (ssh)", "53/udp open (unknown)"]
    assert findings[0].target == "app.test:80" or findings[0].target.endswith(":80")
    assert findings[0].evidence["port"] == 80 and findings[0].evidence["product"] == "nginx"


def test_xml_that_is_broken_oversized_or_declares_entities_is_refused_not_read():
    from redops.tools import generic_adapter as g
    adapter = _adapter_for(base(**out(format="xml", records="host/port")))
    assert adapter.parse("") == []
    assert adapter.parse("<a><b></a>") == []
    bomb = '<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "aaaa">]><a><host><port>&x;</port></host></a>'
    assert adapter.parse(bomb) == []
    big = "<a>" + "<host><port/></host>" * 1 + "</a>"
    assert len(adapter.parse(big)) == 1
    old = g._MAX_XML_BYTES
    g._MAX_XML_BYTES = 10
    try:
        assert adapter.parse(big) == []
    finally:
        g._MAX_XML_BYTES = old


def test_xml_records_are_capped_and_deep_nesting_does_not_recurse_forever():
    from redops.tools import generic_adapter as g
    adapter = _adapter_for(base(**out(format="xml", records="r")))
    deep = "<a><r>" + "<x>" * 200 + "</x>" * 200 + "</r></a>"
    assert len(adapter.parse(deep)) == 1
    many = "<a>" + "<r/>" * (g._MAX_RECORDS + 5) + "</a>"
    assert len(adapter.parse(many)) == g._MAX_RECORDS


# ── several commands ───────────────────────────────────────────────────────

TWO_STEPS = """\
    schema: 1
    id: two_step
    capability: web_path_discovery
    description: test tool, two commands
    binary: {py}
    risk: LOW
    options:
      port: {{}}
    files:
      seed: {{content: "{{target}}:{{options.port|'80'}}\\n"}}
      result: {{}}
    steps:
      - command:
          - {py}
          - -c
          - "import sys; open(sys.argv[2], 'w').write(open(sys.argv[1]).read().upper() + '/extra 200' + chr(10))"
          - "{{files.seed}}"
          - "{{files.result}}"
      - command:
          - {py}
          - -c
          - "import sys; open(sys.argv[1], 'a').write('/last 301' + chr(10))"
          - "{{files.result}}"
    output:
      format: regex
      from: result
      pattern: '^(?P<path>\\S+) (?P<code>\\d+)$'
      finding:
        type: web_path
        target: "{{path}}"
        title: "{{path}} {{code}}"
        severity: info
"""


def test_steps_run_in_order_share_temp_files_and_the_output_comes_from_a_file(tmp_path):
    adapter, proc, findings = run_tool(tmp_path, TWO_STEPS.format(py=PY), "two_step", "web_path_discovery")
    assert proc.returncode == 0
    # step 1 wrote the upper-cased seed ("APP.TEST:80") then /extra; step 2 appended /last
    assert [f.title for f in findings] == ["/extra 200", "/last 301"]
    paths = list(adapter._files.values())
    assert len(paths) == 2 and all(p.exists() for p in paths)           # still there for the parser ...
    adapter.cleanup()                                                    # ... and deleted by the engine afterwards
    assert not any(p.exists() for p in paths) and adapter._files == {}


def test_a_file_content_can_use_the_target_and_an_option_with_a_fallback(tmp_path):
    (tmp_path / "two_step.yaml").write_text(TWO_STEPS.format(py=PY), encoding="utf-8")
    registry = PluginRegistry()
    loader.load_all(registry, operator_dir=tmp_path)
    adapter = registry.resolve("web_path_discovery", tool_id="two_step")
    adapter.reset_report()
    try:
        adapter.execute("app.test", {"engagement_id": "e1", "port": 8080})
        assert adapter._files["seed"].read_text() == "app.test:8080\n"
        adapter.cleanup()
        assert not adapter._files
        adapter.execute("app.test", {"engagement_id": "e1"})
        assert adapter._files["seed"].read_text() == "app.test:80\n"
    finally:
        adapter.cleanup()
        KNOWN_TOOLS.pop("two_step", None)


FAILING = """\
    schema: 1
    id: fail_step
    capability: web_path_discovery
    binary: {py}
    risk: LOW
    files:
      marker: {{}}
    steps:
      - command: [{py}, -c, "import sys; sys.exit(3)"]
      - command: [{py}, -c, "import sys; open(sys.argv[1], 'w').write('ran')", "{{files.marker}}"]
    output:
      format: lines
      finding: {{type: p, target: "{{line}}", title: "{{line}}"}}
"""


def test_the_first_failing_step_ends_the_run_and_is_reported(tmp_path):
    (tmp_path / "fail_step.yaml").write_text(FAILING.format(py=PY), encoding="utf-8")
    registry = PluginRegistry()
    loader.load_all(registry, operator_dir=tmp_path)
    adapter = registry.resolve("web_path_discovery", tool_id="fail_step")
    adapter.reset_report()
    try:
        proc = adapter.execute("app.test", {"engagement_id": "e1"})
        assert proc.returncode == 3
        assert not adapter._files["marker"].exists()                      # step 2 never ran
        assert adapter.report.failed == 1 and "exited with 3" in adapter.report.errors[0].message
    finally:
        adapter.cleanup()
        KNOWN_TOOLS.pop("fail_step", None)


def test_the_per_step_timeout_and_the_manifest_default_both_reach_run_command(tmp_path):
    text = TWO_STEPS.format(py=PY).replace("      - command:\n          - " + PY + "\n          - -c\n          - \"import sys; open(sys.argv[1], 'a')",
                                           "      - timeout_seconds: 7\n        command:\n          - " + PY + "\n          - -c\n          - \"import sys; open(sys.argv[1], 'a')")
    assert "timeout_seconds: 7" in text
    (tmp_path / "two_step.yaml").write_text(text, encoding="utf-8")
    registry = PluginRegistry()
    loader.load_all(registry, operator_dir=tmp_path)
    adapter = registry.resolve("web_path_discovery", tool_id="two_step")
    adapter.reset_report()
    seen = []
    real = adapter.run_command
    adapter.run_command = lambda argv, timeout=None: (seen.append(timeout), real(argv, timeout=timeout))[1]
    try:
        adapter.execute("app.test", {"engagement_id": "e1"})
        assert seen == [None, 7]
    finally:
        adapter.cleanup()
        KNOWN_TOOLS.pop("two_step", None)
