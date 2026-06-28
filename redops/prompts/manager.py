from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass
class PromptTemplate:
    id: str
    version: str
    phase: str
    task_type: str
    description: str
    route_hint: str
    model_hint: str
    variables: list[str]
    expected_output_schema: str
    template: str


@dataclass
class ValidationResult:
    valid: bool
    errors: list[str]
    parsed: dict | None


class PromptManager:
    def __init__(self, prompts_dir: str | Path | None = None) -> None:
        if prompts_dir is None:
            prompts_dir = Path(__file__).parent
        self._dir = Path(prompts_dir)
        self._templates: dict[tuple[str, str], PromptTemplate] = {}
        self._load_all()

    def _load_all(self) -> None:
        for yaml_file in self._dir.rglob("*.yaml"):
            try:
                raw = yaml.safe_load(yaml_file.read_text(encoding="utf-8")) or {}
                tmpl = PromptTemplate(
                    id=str(raw.get("id", yaml_file.stem)),
                    version=str(raw.get("version", "1")),
                    phase=str(raw.get("phase", "")),
                    task_type=str(raw.get("task_type", "")),
                    description=str(raw.get("description", "")),
                    route_hint=str(raw.get("route_hint", "LOCAL")),
                    model_hint=str(raw.get("model_hint", "general")),
                    variables=list(raw.get("variables") or []),
                    expected_output_schema=str(raw.get("expected_output_schema", "")),
                    template=str(raw.get("template", "")),
                )
                self._templates[(tmpl.id, tmpl.version)] = tmpl
            except Exception:
                pass

    def load(self, prompt_id: str, version: str = "latest") -> PromptTemplate:
        if version == "latest":
            candidates = [
                (v, tmpl) for (pid, v), tmpl in self._templates.items() if pid == prompt_id
            ]
            if not candidates:
                raise KeyError(f"No prompt found with id={prompt_id!r}")
            candidates.sort(key=lambda x: [int(p) for p in x[0].split(".") if p.isdigit()])
            return candidates[-1][1]
        key = (prompt_id, version)
        if key not in self._templates:
            raise KeyError(f"Prompt {prompt_id!r} version {version!r} not found")
        return self._templates[key]

    def render(self, template: PromptTemplate, variables: dict) -> str:
        return template.template.format_map(variables)

    def list_by_phase(self, phase: str) -> list[PromptTemplate]:
        return [t for t in self._templates.values() if t.phase == phase]

    def validate_output(self, raw: str, schema_id: str) -> ValidationResult:
        try:
            parsed = json.loads(raw)
            return ValidationResult(valid=True, errors=[], parsed=parsed)
        except json.JSONDecodeError as exc:
            return ValidationResult(valid=False, errors=[str(exc)], parsed=None)
