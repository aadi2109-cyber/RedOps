from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ToolMetadata:
    tool_id: str
    binary_name: str
    binary_version: str
    capabilities: list[str]       # capability IDs this adapter implements
    supported_phases: list[str]
    input_types: list[str]
    output_schema: str
    requirements: list[str]
    estimated_runtime_s: int
    risk_level: str               # LOW | MEDIUM | HIGH | CRITICAL
    required_privileges: str      # "none" | "root" | "operator_gate"
    installed: bool = True        # set False by ToolDiscovery if binary missing
    priority: int = 100           # lower is preferred by resolve(); ties keep registration order


class PluginRegistry:
    """
    Capability-based registry. Adapters register against capability_id.
    resolve() returns the best installed adapter for a given capability + context.
    """

    _instance: PluginRegistry | None = None

    def __init__(self) -> None:
        # capability_id → list of (adapter_class, ToolMetadata)
        self._registry: dict[str, list[tuple[type, ToolMetadata]]] = {}
        # tool_id → ToolMetadata for direct lookups
        self._by_tool_id: dict[str, ToolMetadata] = {}

    @classmethod
    def get_instance(cls) -> PluginRegistry:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def reset(cls) -> None:
        cls._instance = None

    def register(
        self,
        adapter_class_or_capability: type | str,
        metadata_or_adapter: "ToolMetadata | type",
        metadata: "ToolMetadata | None" = None,
    ) -> None:
        """
        Supports both calling conventions:
          register(capability_id, adapter_class, metadata)   ← v0.3 API
          register(adapter_class, metadata)                  ← v0.2 legacy API
        """
        if isinstance(adapter_class_or_capability, str):
            # v0.3 API: register(capability_id, adapter_class, metadata)
            capability_id: str = adapter_class_or_capability
            adapter_class: type = metadata_or_adapter  # type: ignore[assignment]
            meta: ToolMetadata = metadata  # type: ignore[assignment]
        else:
            # v0.2 legacy: register(adapter_class, metadata) — derive cap from metadata
            adapter_class = adapter_class_or_capability
            meta = metadata_or_adapter  # type: ignore[assignment]
            capability_id = meta.capabilities[0] if meta.capabilities else meta.tool_id

        self._registry.setdefault(capability_id, []).append((adapter_class, meta))
        self._by_tool_id[meta.tool_id] = meta

    def set_installed(self, tool_id: str, installed: bool) -> None:
        """Called by ToolDiscovery to mark tools present/absent."""
        if tool_id in self._by_tool_id:
            self._by_tool_id[tool_id].installed = installed
            # Update all registry entries for this tool
            for entries in self._registry.values():
                for _, m in entries:
                    if m.tool_id == tool_id:
                        m.installed = installed

    def resolve(
        self,
        capability_id: str,
        target_type: "str | None" = None,
        opsec_policy: "object | None" = None,
        tool_id: "str | None" = None,
    ) -> "object | None":
        """
        Returns best installed adapter instance for capability, or None.
        Selection priority: installed → meets opsec → first match wins.
        Planner treats None as capability unavailable.

        tool_id pins one tool: only that tool's adapter is considered, and it must still
        be installed and meet the opsec level. A pin never falls back to another tool.
        """
        candidates = self._registry.get(capability_id, [])
        if tool_id is not None:
            candidates = [c for c in candidates if c[1].tool_id == tool_id]
        opsec_level = getattr(opsec_policy, "level", "NORMAL") if opsec_policy else "NORMAL"
        for adapter_class, meta in sorted(candidates, key=lambda c: c[1].priority):  # stable
            if not meta.installed:
                continue
            if opsec_level == "SILENT" and meta.risk_level not in ("LOW",):
                continue
            return adapter_class()
        return None

    def tools_for(self, capability_id: str, opsec_policy: "object | None" = None) -> list[ToolMetadata]:
        """The installed tools that could run ``capability_id`` at this opsec level, best first (the order
        ``resolve()`` tries them in). The first one is what runs when nothing is pinned."""
        opsec_level = getattr(opsec_policy, "level", "NORMAL") if opsec_policy else "NORMAL"
        entries = sorted(self._registry.get(capability_id, []), key=lambda c: c[1].priority)
        return [m for _, m in entries
                if m.installed and not (opsec_level == "SILENT" and m.risk_level not in ("LOW",))]

    def list_capabilities(self, installed_only: bool = True) -> list[str]:
        result = []
        for cap_id, entries in self._registry.items():
            if installed_only:
                if any(m.installed for _, m in entries):
                    result.append(cap_id)
            else:
                result.append(cap_id)
        return sorted(result)

    # ── Legacy v0.2 compatibility ──────────────────────────────────────────

    def get_by_capability(self, capability: str, phase: str) -> list[type]:
        """Legacy: returns list of adapter classes for capability+phase."""
        return [
            cls for cls, meta in self._registry.get(capability, [])
            if phase in meta.supported_phases
        ]

    def get_by_tool_id(self, tool_id: str) -> type | None:
        for entries in self._registry.values():
            for cls, meta in entries:
                if meta.tool_id == tool_id:
                    return cls
        return None

    def get_metadata(self, tool_id: str) -> ToolMetadata | None:
        return self._by_tool_id.get(tool_id)
