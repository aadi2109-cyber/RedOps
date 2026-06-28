from __future__ import annotations

from typing import Any

try:
    from redops.adapters.base import ToolAdapter
    from redops.models.phase_result import PhaseResult
except ImportError:
    from adapters.base import ToolAdapter
    from models.phase_result import PhaseResult


class PhaseNotReady(RuntimeError):
    pass


class FfufAdapter(ToolAdapter):
    name = "ffuf"
    phase = "recon"
    timeout_seconds = 120

    def run(self, target: str, options: dict[str, Any]) -> PhaseResult:
        self._scope_check(target)
        raise PhaseNotReady("ffuf executes in scanning phase")

    def parse_output(self, raw: str) -> list[dict[str, Any]]:
        return []

