"""
loader.py — find tool manifests, validate them and register each as an adapter.

Built-in manifests ship next to this file (``redops/tools/*.yaml``). Operator manifests are
read from ``~/.redops/tools/*.yaml`` (or the directory in ``REDOPS_TOOLS_DIR``). A broken
built-in manifest is a bug and raises; a broken operator manifest is reported and skipped so
one bad file never stops the others or the run. An operator manifest cannot replace a tool
that is already registered.
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from redops.core.plugin_registry import PluginRegistry, ToolMetadata
from redops.core.tool_discovery import KNOWN_TOOLS, ToolSpec
from redops.tools.generic_adapter import build_adapter_class
from redops.tools.manifest import ManifestError, ToolManifest, parse_manifest

logger = logging.getLogger(__name__)

BUILTIN_DIR = Path(__file__).parent
_MAX_MANIFEST_BYTES = 64 * 1024


@dataclass
class LoadReport:
    loaded: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)          # already registered
    errors: list[tuple[str, str]] = field(default_factory=list)   # (file, message)


def operator_tools_dir() -> Path:
    override = os.environ.get("REDOPS_TOOLS_DIR")
    return Path(override) if override else Path.home() / ".redops" / "tools"


def read_manifest(path: Path, *, builtin: bool = False) -> ToolManifest:
    try:
        if path.stat().st_size > _MAX_MANIFEST_BYTES:
            raise ManifestError(f"{path}: larger than {_MAX_MANIFEST_BYTES} bytes")
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        raise ManifestError(f"{path}: cannot be read: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ManifestError(f"{path}: not valid YAML: {exc}") from exc
    return parse_manifest(data, str(path), builtin=builtin)


def register_manifest(manifest: ToolManifest, registry: PluginRegistry | None = None) -> type:
    """Register one manifest as an adapter, a discovery entry and registry metadata."""
    registry = registry or PluginRegistry.get_instance()
    adapter_class = build_adapter_class(manifest)
    KNOWN_TOOLS[manifest.id] = ToolSpec(manifest.binary, list(manifest.version_flag), manifest.python_tool)
    registry.register(manifest.capability, adapter_class, ToolMetadata(
        tool_id=manifest.id,
        binary_name=manifest.binary,
        binary_version="",
        capabilities=[manifest.capability],
        supported_phases=[manifest.phase],
        input_types=list(manifest.input_types),
        output_schema=manifest.output_schema,
        requirements=[],
        estimated_runtime_s=manifest.timeout_seconds,
        risk_level=manifest.risk,
        required_privileges="none",
        priority=manifest.priority,
    ))
    return adapter_class


def _load_dir(directory: Path, report: LoadReport, registry: PluginRegistry, *, builtin: bool) -> dict[str, type]:
    classes: dict[str, type] = {}
    if not directory.is_dir():
        return classes
    for path in sorted(directory.glob("*.yaml")):
        try:
            manifest = read_manifest(path, builtin=builtin)
            if registry.get_metadata(manifest.id) is not None:
                report.skipped.append(manifest.id)
                if not builtin:
                    report.errors.append((str(path), f"tool id {manifest.id!r} is already registered"))
                continue
            classes[manifest.id] = register_manifest(manifest, registry)
            report.loaded.append(manifest.id)
        except ManifestError as exc:
            if builtin:
                raise
            report.errors.append((str(path), str(exc)))
            logger.warning("Tool manifest skipped: %s", exc)
    return classes


def load_all(registry: PluginRegistry | None = None, operator_dir: Path | None = None) -> LoadReport:
    """Register every built-in and operator manifest. Safe to call more than once."""
    registry = registry or PluginRegistry.get_instance()
    report = LoadReport()
    _load_dir(BUILTIN_DIR, report, registry, builtin=True)
    _load_dir(operator_dir or operator_tools_dir(), report, registry, builtin=False)
    return report


def builtin_adapter_class(tool_id: str) -> type:
    """The adapter class registered for a built-in manifest (for the legacy ADAPTER_REGISTRY dict)."""
    adapter_class = PluginRegistry.get_instance().get_by_tool_id(tool_id)
    if adapter_class is None:
        raise KeyError(f"no tool {tool_id!r} is registered; was it loaded with load_all()?")
    return adapter_class
