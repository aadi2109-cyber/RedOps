"""
generic_adapter.py — one ToolAdapter, driven by a ToolManifest.

``build_adapter_class`` makes a subclass per manifest (the registry creates adapters with no
arguments). The command runs through ``ToolAdapter.run_command`` — an argv list, never a shell —
so the engine's timeout, cancel and missing-binary handling apply exactly as for a Python
adapter, and the target it receives is the one ExecutionEngine already scope-checked.
"""
from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path
from uuid import uuid4

from redops.adapters.base import ToolAdapter
from redops.adapters.results import ErrorKind
from redops.models.finding import Finding
from redops.tools.manifest import _FILE_SUFFIX, ToolManifest
from redops.tools.template import render

_SEVERITIES = {"critical", "high", "medium", "low", "info"}
_MAX_OPTION_LEN = 2048
_SAFE_NAME = "".join(chr(c) for c in range(128) if chr(c).isalnum()) + ".-"


class OptionValueError(ValueError):
    """An option value the manifest does not allow (shown to the operator, never run)."""


def _option_text(value) -> str:
    if isinstance(value, (list, tuple)):
        return ",".join(str(v) for v in value)
    return str(value)


class GenericCliAdapter(ToolAdapter):
    manifest: ToolManifest   # set on each generated subclass

    def __init__(self) -> None:
        self._output_path: Path | None = None
        self._tool_version = ""

    # ── lifecycle ───────────────────────────────────────────────────────────
    def prepare(self) -> None:
        if not self.manifest.version_flag:
            self._tool_version = "unknown"
            return
        try:
            result = subprocess.run([self.manifest.binary, *self.manifest.version_flag],
                                    capture_output=True, text=True, timeout=5)
            lines = [ln.strip() for ln in (result.stdout or result.stderr).splitlines() if ln.strip()]
            self._tool_version = next((ln for ln in lines if "version" in ln.lower()), lines[0] if lines else "")
        except FileNotFoundError:
            self._tool_version = "not_found"

    def execute(self, target: str, options: dict) -> subprocess.CompletedProcess:
        m = self.manifest
        engagement_id = str(options.get("engagement_id", uuid4().hex[:8])).replace("/", "_").replace("\\", "_")
        if m.output_file:
            safe = "".join(c if c in _SAFE_NAME else "_" for c in target)
            self._output_path = (Path(tempfile.gettempdir())
                                 / f"{m.id}_{engagement_id}_{safe}_{uuid4().hex[:6]}{_FILE_SUFFIX[m.output_format]}")
        context = {"target": target, "output_file": str(self._output_path or ""),
                   "options": self._option_values(options)}
        return self.run_command(self._argv(context))

    def _option_values(self, options: dict) -> dict:
        values = {}
        for name, spec in self.manifest.options.items():
            value = options.get(name, spec.default)
            if value is None or value == "" or value == []:
                continue
            text = _option_text(value)
            if len(text) > _MAX_OPTION_LEN or "\x00" in text or "\n" in text or "\r" in text:
                raise OptionValueError(f"option {name!r} has an unusable value")
            if spec.pattern is not None and not spec.pattern.fullmatch(text):
                raise OptionValueError(f"option {name!r} does not match its allowed pattern")
            if text.startswith("-") and not spec.allow_dash:
                raise OptionValueError(f"option {name!r} may not start with '-' (it would be read as a flag)")
            values[name] = value
        return values

    def _argv(self, context: dict) -> list[str]:
        argv: list[str] = []
        for item in self.manifest.command:
            if item.optional_group:
                needed = {p.split(".", 1)[1] for t in item.templates for p in t.paths() if p.startswith("options.")}
                if not needed <= set(context["options"]):
                    continue
            for template in item.templates:
                missing = [p for p in template.paths()
                           if p.startswith("options.") and p.split(".", 1)[1] not in context["options"]]
                if missing:
                    raise OptionValueError(f"option {missing[0].split('.', 1)[1]!r} is required but not set")
                argv.append(_option_text(render(template, context)))
        return argv

    def capture_stdout(self, proc: subprocess.CompletedProcess) -> str:
        if self._output_path and self._output_path.exists():
            return self._output_path.read_text(encoding="utf-8", errors="replace")
        return proc.stdout or ""

    def capture_stderr(self, proc: subprocess.CompletedProcess) -> str:
        return proc.stderr or ""

    # ── output → findings ───────────────────────────────────────────────────
    def parse(self, raw: str) -> list[dict]:
        name, fmt = self.manifest.id, self.manifest.output_format
        if fmt == "lines":
            return [{"line": line.strip()} for line in raw.splitlines() if line.strip()]
        if fmt == "json":
            try:
                data = json.loads(raw) if raw.strip() else []
            except json.JSONDecodeError:
                self.report.mark_output_unusable(ErrorKind.PARSE, f"{name} output was not valid JSON")
                return []
            data = data if isinstance(data, list) else [data]
            return [d for d in data if isinstance(d, dict)]
        results, bad = [], 0
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                bad += 1
                continue
            if isinstance(item, dict):
                results.append(item)
        if bad:
            self.report.warn(f"{name}: {bad} output line(s) were not valid JSON and were skipped")
            if not results:
                self.report.mark_output_unusable(ErrorKind.PARSE, f"{name} output contained no valid JSON")
        return results

    def normalize(self, parsed: list[dict]) -> list[dict]:
        spec = self.manifest.finding
        normalized = []
        for record in parsed:
            context = {**record, "$": record}
            severity = str(render(spec.severity, context) or "info").lower()
            cvss = render(spec.cvss_score, context) if spec.cvss_score is not None else 0.0
            normalized.append({
                "type": str(render(spec.type, context)),
                "target": str(render(spec.target, context)),
                "title": str(render(spec.title, context)),
                "description": str(render(spec.description, context)),
                "severity": severity if severity in _SEVERITIES else "medium",
                "cvss_score": float(cvss) if isinstance(cvss, (int, float)) else 0.0,
                "evidence": {k: render(t, context) for k, t in spec.evidence.items()},
                "_record": record,
            })
        return normalized

    def produce_findings(self, normalized: list[dict], engagement_id: str) -> list[Finding]:
        m = self.manifest
        findings = []
        for item in normalized:
            hashed = item["evidence"] if m.hash_of == "evidence" else item["_record"]
            findings.append(Finding(
                engagement_id=engagement_id,
                phase=self.phase,
                title=item["title"],
                severity=item["severity"],
                description=item["description"],
                evidence=item["evidence"],
                type=item["type"],
                target=item["target"],
                cvss_score=item["cvss_score"],
                producing_tool=self.name,
                tool_version=self._tool_version,
                producing_module=self.phase,
                raw_output_hash=self.hash_output(str(hashed)),
            ))
        return findings

    def cleanup(self) -> None:
        if self._output_path:
            self._output_path.unlink(missing_ok=True)
            self._output_path = None


def build_adapter_class(manifest: ToolManifest) -> type[GenericCliAdapter]:
    return type(
        f"{manifest.id.title().replace('_', '')}ManifestAdapter",
        (GenericCliAdapter,),
        {
            "manifest": manifest, "name": manifest.id, "phase": manifest.phase,
            "timeout_seconds": manifest.timeout_seconds, "requires_network": manifest.requires_network,
        },
    )
