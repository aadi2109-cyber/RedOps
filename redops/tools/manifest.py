"""
manifest.py — parse and validate a tool manifest (YAML) into a ``ToolManifest``.

A manifest describes ONE external command-line tool for ONE existing capability. It is
data, not code: the loader checks every field here before anything is registered, and
rejects unknown keys, so a typo is an error instead of a silently ignored setting.
See docs/tool-manifests.md for the field reference.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import NoReturn

from redops.core.capability_registry import CAPABILITY_REGISTRY
from redops.core.task_contract import LLM_OPTION_KEYS
from redops.tools.template import Template, TemplateError, compile_template

SCHEMA_VERSION = 1
RISK_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
OUTPUT_FORMATS = ("lines", "jsonl", "json")
_FILE_SUFFIX = {"lines": ".txt", "jsonl": ".jsonl", "json": ".json"}
_ID_RE = re.compile(r"^[a-z][a-z0-9_]{1,40}$")
_BINARY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")     # a bare name found on PATH
_OPTION_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")
_SEVERITIES = ("critical", "high", "medium", "low", "info")
_COMMAND_ROOTS = ("target", "output_file", "options")
_MAX_COMMAND_ITEMS = 60

_TOP_KEYS = {
    "schema", "id", "capability", "description", "binary", "version_flag", "python_tool", "risk", "phase",
    "timeout_seconds", "priority", "input_types", "output_schema", "requires_network", "options", "command",
    "output",
}
_OPTION_KEYS = {"default", "pattern", "allow_dash"}
_OUTPUT_KEYS = {"format", "file", "hash_of", "finding"}
_FINDING_KEYS = {"type", "target", "title", "description", "severity", "cvss_score", "evidence"}


class ManifestError(ValueError):
    """A manifest is invalid. The message names the file and the field."""


@dataclass(frozen=True)
class OptionSpec:
    name: str
    default: object = None
    pattern: re.Pattern | None = None
    allow_dash: bool = False


@dataclass(frozen=True)
class CommandItem:
    templates: tuple[Template, ...]      # one template, or a group included only when all its options are set

    @property
    def optional_group(self) -> bool:
        return len(self.templates) > 1


@dataclass(frozen=True)
class FindingSpec:
    type: Template
    target: Template
    title: Template
    description: Template
    severity: Template
    cvss_score: Template | None
    evidence: dict[str, Template]


@dataclass(frozen=True)
class ToolManifest:
    id: str
    capability: str
    description: str
    binary: str
    version_flag: tuple[str, ...]
    python_tool: bool
    risk: str
    phase: str
    timeout_seconds: int
    priority: int
    input_types: tuple[str, ...]
    output_schema: str
    requires_network: bool
    options: dict[str, OptionSpec]
    command: tuple[CommandItem, ...]
    output_format: str
    output_file: bool
    hash_of: str
    finding: FindingSpec
    source: str = ""
    builtin: bool = False


def _fail(source: str, message: str) -> NoReturn:
    raise ManifestError(f"{source}: {message}")


def _expect(source, data, key, types, default=None, required=False):
    if key not in data:
        if required:
            _fail(source, f"missing required field {key!r}")
        return default
    value = data[key]
    if isinstance(value, bool) and bool not in (types if isinstance(types, tuple) else (types,)):
        _fail(source, f"{key!r} must be {_names(types)}")
    if not isinstance(value, types):
        _fail(source, f"{key!r} must be {_names(types)}")
    return value


def _names(types) -> str:
    types = types if isinstance(types, tuple) else (types,)
    return " or ".join(t.__name__ for t in types)


def _unknown(source: str, data: dict, allowed: set[str], where: str = "") -> None:
    extra = sorted(set(data) - allowed)
    if extra:
        _fail(source, f"unknown field(s) {', '.join(map(repr, extra))}{where}")


def _template(source: str, text, where: str) -> Template:
    try:
        return compile_template(text)
    except TemplateError as exc:
        _fail(source, f"{where}: {exc}")


def parse_manifest(data, source: str, *, builtin: bool = False) -> ToolManifest:
    if not isinstance(data, dict):
        _fail(source, "a manifest must be a YAML mapping")
    _unknown(source, data, _TOP_KEYS)
    if data.get("schema") != SCHEMA_VERSION:
        _fail(source, f"'schema' must be {SCHEMA_VERSION}")

    tool_id = _expect(source, data, "id", str, required=True)
    if not _ID_RE.match(tool_id):
        _fail(source, "'id' must be lower-case letters, digits and underscores, starting with a letter")
    capability = _expect(source, data, "capability", str, required=True)
    cap = CAPABILITY_REGISTRY.get(capability)
    if cap is None:
        _fail(source, f"unknown capability {capability!r} (a manifest implements an existing capability)")
    phase = _expect(source, data, "phase", str, default=cap.phase)
    if phase != cap.phase:
        _fail(source, f"'phase' {phase!r} does not match capability {capability!r} (phase {cap.phase!r})")

    binary = _expect(source, data, "binary", str, required=True)
    if not _BINARY_RE.match(binary):
        _fail(source, "'binary' must be a bare program name found on PATH (no slashes or spaces)")
    version_flag = _expect(source, data, "version_flag", list, default=[])
    if not all(isinstance(v, str) for v in version_flag):
        _fail(source, "'version_flag' must be a list of text")
    risk = str(_expect(source, data, "risk", str, default="HIGH")).upper()   # unspecified = approval-worthy
    if risk not in RISK_LEVELS:
        _fail(source, f"'risk' must be one of {', '.join(RISK_LEVELS)}")
    timeout = _expect(source, data, "timeout_seconds", int, default=120)
    if not 1 <= timeout <= 3600:
        _fail(source, "'timeout_seconds' must be between 1 and 3600")
    priority = _expect(source, data, "priority", int, default=100)
    input_types = _expect(source, data, "input_types", list, default=[])
    if not all(isinstance(v, str) for v in input_types):
        _fail(source, "'input_types' must be a list of text")

    options = _parse_options(source, data, capability)
    command = _parse_command(source, data, binary, options)
    uses_file = any("output_file" in t.paths() for item in command for t in item.templates)

    out = _expect(source, data, "output", dict, required=True)
    _unknown(source, out, _OUTPUT_KEYS, " in 'output'")
    fmt = _expect(source, out, "format", str, required=True)
    if fmt not in OUTPUT_FORMATS:
        _fail(source, f"output 'format' {fmt!r} is not supported (supported: {', '.join(OUTPUT_FORMATS)})")
    has_file = _expect(source, out, "file", bool, default=False)
    if has_file != uses_file:
        _fail(source, "output 'file: true' and a {output_file} placeholder in 'command' go together")
    hash_of = _expect(source, out, "hash_of", str, default="record")
    if hash_of not in ("record", "evidence"):
        _fail(source, "output 'hash_of' must be 'record' or 'evidence'")
    finding = _parse_finding(source, _expect(source, out, "finding", dict, required=True))

    return ToolManifest(
        id=tool_id, capability=capability, description=str(_expect(source, data, "description", str, default="")),
        binary=binary, version_flag=tuple(version_flag),
        python_tool=_expect(source, data, "python_tool", bool, default=False), risk=risk, phase=phase,
        timeout_seconds=timeout, priority=priority, input_types=tuple(input_types),
        output_schema=str(_expect(source, data, "output_schema", str, default="")),
        requires_network=_expect(source, data, "requires_network", bool, default=True),
        options=options, command=command, output_format=fmt, output_file=has_file, hash_of=hash_of,
        finding=finding, source=source, builtin=builtin,
    )


def _parse_options(source: str, data: dict, capability: str) -> dict[str, OptionSpec]:
    raw = _expect(source, data, "options", dict, default={})
    allowed = LLM_OPTION_KEYS.get(capability, frozenset())
    options: dict[str, OptionSpec] = {}
    for name, spec in raw.items():
        if not isinstance(name, str) or not _OPTION_NAME_RE.match(name):
            _fail(source, f"option name {name!r} is not valid")
        if name not in allowed:
            _fail(source, f"option {name!r} is not one of the options capability {capability!r} accepts "
                          f"({', '.join(sorted(allowed)) or 'none'})")
        spec = {} if spec is None else spec
        if not isinstance(spec, dict):
            _fail(source, f"option {name!r} must be a mapping")
        _unknown(source, spec, _OPTION_KEYS, f" in option {name!r}")
        pattern = spec.get("pattern")
        try:
            compiled = re.compile(pattern) if pattern is not None else None
        except (re.error, TypeError) as exc:
            _fail(source, f"option {name!r} pattern is not a valid regular expression: {exc}")
        options[name] = OptionSpec(name, spec.get("default"), compiled, bool(spec.get("allow_dash", False)))
    return options


def _parse_command(source: str, data: dict, binary: str, options: dict[str, OptionSpec]) -> tuple[CommandItem, ...]:
    raw = _expect(source, data, "command", list, required=True)
    if not raw or len(raw) > _MAX_COMMAND_ITEMS:
        _fail(source, f"'command' must have between 1 and {_MAX_COMMAND_ITEMS} items")
    if raw[0] != binary:
        _fail(source, "the first 'command' item must be the 'binary' name, written out")
    items = []
    for index, entry in enumerate(raw):
        group = entry if isinstance(entry, list) else [entry]
        if not group or not all(isinstance(g, str) for g in group):
            _fail(source, f"'command' item {index} must be text or a list of text")
        templates = tuple(_template(source, g, f"'command' item {index}") for g in group)
        for template in templates:
            for path in template.paths():
                root, _, rest = path.partition(".")
                if root not in _COMMAND_ROOTS or path == "$":
                    _fail(source, f"'command' item {index}: {path!r} is not available "
                                  f"(use {', '.join(_COMMAND_ROOTS)})")
                if root == "options" and rest not in options:
                    _fail(source, f"'command' item {index}: option {rest!r} is not declared under 'options'")
        if len(templates) > 1 and not any(p.startswith("options.") for t in templates for p in t.paths()):
            _fail(source, f"'command' item {index}: an optional group must use at least one option")
        items.append(CommandItem(templates))
    return tuple(items)


def _parse_finding(source: str, data: dict) -> FindingSpec:
    _unknown(source, data, _FINDING_KEYS, " in 'output.finding'")
    for key in ("type", "target", "title"):
        if key not in data:
            _fail(source, f"'output.finding' needs {key!r}")

    def tpl(key, default=None):
        value = data.get(key, default)
        return None if value is None else _template(source, value if isinstance(value, str) else str(value),
                                                    f"output.finding.{key}")

    evidence = {}
    for name, text in (data.get("evidence") or {}).items():
        if not isinstance(name, str) or not isinstance(text, (str, int, float)):
            _fail(source, "'output.finding.evidence' must map names to text")
        evidence[name] = _template(source, str(text), f"output.finding.evidence.{name}")
    severity = tpl("severity", "info")
    if severity.whole_token is False and not severity.placeholders and severity.source.lower() not in _SEVERITIES:
        _fail(source, f"output.finding.severity {severity.source!r} is not one of {', '.join(_SEVERITIES)}")
    return FindingSpec(
        type=tpl("type"), target=tpl("target"), title=tpl("title"), description=tpl("description", ""),
        severity=severity, cvss_score=tpl("cvss_score"), evidence=evidence,
    )
