# Codex Context for RedOps

## Project Overview

RedOps is a Python CLI framework for scoped, operator-gated red-team and penetration-test automation. It models engagements around targets, runbooks, objectives, capabilities, tool adapters, findings, and reports.

The CLI entrypoint is `redops/main.py` via `python3 -m redops.main`. The main `start` flow loads a scope YAML, initializes SQLite storage, validates the target through `ScopeGate`, builds a `RedOpsOrchestrator`, wires an `AgentLoop` and optional `CyberAgent`, executes the selected runbook, and auto-generates a JSON report.

The project is currently marked in `PLAN.md` as v0.3.2 complete. That file is the closest thing to a README and includes known runtime tool inventory and current gaps.

## Directory Map

- `redops/main.py` - Typer CLI commands: `start`, `runbooks`, `guide`, `pivot`, `status`, `findings`, `report`, and `init-db`.
- `redops/core/` - planning, execution, policy enforcement, event bus, opsec, LLM routing, option schemas, target detection, capability metadata, and agent loop.
- `redops/orchestrator/` - engagement orchestration, workflow engine, state machine, and operator audit logging.
- `redops/kernel/` - durable workflow state, fact storage, evidence, relations, replay, and ledger pieces.
- `redops/runbooks/` - runbook definitions and objective templates.
- `redops/adapters/` - tool adapter implementations for recon, scanning, CVE correlation, exploitation, and related registry glue.
- `redops/models/` - Pydantic/dataclass/Peewee models for engagements, objectives, findings, goals, phase results, and DB records.
- `redops/reporting/` - JSON and Markdown report generation.
- `redops/prompts/` - prompt templates and manager code.
- `tests/` - unit and smoke tests for events, scope, routing, policy, planner behavior, adapters, schema handling, and injection containment.
- `localhost_scope.yaml` - sample local-only scope for localhost testing.
- `redops.sqlite3`, `operator.log.jsonl`, `data/` - local runtime state/artifacts; treat as generated state unless the user asks otherwise.

## Setup and Common Commands

Dependencies are listed in `requirements.txt`: `pydantic`, `pydantic-settings`, `PyYAML`, `peewee`, `structlog`, `typer`, and `anthropic`.

Typical local setup and checks from `PLAN.md`:

```bash
cd /home/aadi/claude/redops
source .redops-venv/Scripts/activate
python3 -m pytest tests/test_v2_smoke.py -q
```

Useful CLI commands:

```bash
python3 -m redops.main runbooks
python3 -m redops.main init-db
python3 -m redops.main start --target localhost --scope localhost_scope.yaml --runbook full-pentest --goal "Map all open services on localhost"
python3 -m redops.main status --engagement-id eng-<id>
python3 -m redops.main findings --engagement-id eng-<id>
python3 -m redops.main report --engagement-id eng-<id> --output report.md
```

Git may reject this WSL UNC path as dubious ownership from Windows PowerShell. For one-off read commands, use:

```bash
git -c safe.directory=//wsl.localhost/Ubuntu/home/aadi/claude/redops status --short
```

## Architecture and Main Flows

- Runbooks live in `redops/runbooks/library.py`. Built-ins are `passive-recon`, `web-surface`, `api-audit`, and `full-pentest`.
- Capability metadata lives in `redops/core/capability_registry.py`. The graph covers recon, scanning, vuln analysis, exploitation, and post-exploitation capabilities.
- The planner path ranks currently unblocked capabilities from completed capability runs, runbook filters, target type, opsec, installed adapter availability, objective scope, and optional LLM ranking.
- `ExecutionEngine.execute_task` is the single authoritative tool execution path. It applies scope checks and `PolicyEngine.evaluate()` before resolving adapters or spawning subprocess-backed tools.
- `PolicyEngine` is the central policy enforcement point for option sanitization, runbook exclusions, phase exclusions, port allowlisting, opsec ceilings, prerequisite checks, and operator gates.
- Exploitation and post-exploitation are globally gated. Runbooks can add gates, such as `web-surface` gating `vuln_analysis`.
- `FactStore` in `redops/kernel/facts.py` backs the legacy `MemoryManager` shim and mirrors findings into both `mm_findings` and kernel-native `k_facts`.
- LLM planning context fences discovered attack-surface data as untrusted and sanitizes control characters/fence markers before rendering into prompts.
- Reporting builds normalized `EngagementReport` objects and writes JSON or Markdown in `redops/reporting/report.py`.

## Coding Conventions

- Prefer existing deterministic safety boundaries over moving checks into adapters or LLM-authored logic.
- Keep adapters focused on prepare/execute/capture/parse/normalize/produce-findings behavior; scope and policy belong in core execution/policy.
- Capability IDs, phases, finding types, and runbook definitions are controlled vocabularies. Update tests when changing these contracts.
- Finding text and target-derived data may be hostile. Preserve prompt-injection containment around planning context and option sanitization.
- Use ASCII in source/docs unless the touched file already intentionally uses Unicode.
- The codebase uses Python type hints, dataclasses, Pydantic settings/models, Peewee records, and Typer CLI patterns.

## Testing and Verification

Run targeted tests after doc-independent code changes:

```bash
python3 -m pytest tests/test_v2_smoke.py -q
python3 -m pytest tests/test_policy_enforcement.py tests/test_option_schemas.py tests/test_injection_containment.py -q
python3 -m pytest tests -q
```

Important test areas:

- Scope enforcement: `tests/test_v2_smoke.py`, `tests/test_policy_enforcement.py`
- Option sanitization and injection containment: `tests/test_option_schemas.py`, `tests/test_injection_containment.py`
- Runbook/policy contracts: `tests/test_runbook_policy.py`
- Ledger behavior: `tests/test_ledger.py`

For documentation-only changes, no runtime test is normally required; verify the content against source files and review `git diff -- CODEX_CONTEXT.md`.

## Operational Notes and Gotchas

- Current sample scope only allows `localhost`, loopback CIDRs, and ports `80`, `443`, `8000`, and `8080`.
- `PLAN.md` says this environment had `nmap`, `ffuf`, `sqlmap`, and HTTP-only `nvd_cve` available, while `subfinder`, `amass`, `dnsx`, `nuclei`, and `nikto` were not installed at that time. Re-check before relying on external binaries.
- `nuclei` has an adapter but may not be installed.
- `sqlmap` is wrapped through Python and is gated by exploitation policy.
- Known gaps from `PLAN.md`: `web_path_discovery` may not enumerate every HTTP port, objective criteria checks are approximate, orchestrator `_condition_met` uses naive string matching, LLM ranking falls back when providers are unavailable, and a Rich TUI dashboard has not been started.
- The working tree had an existing untracked `.claude/` directory before this file was created; do not assume it belongs to the current change.

## Open Questions

- No open questions for basic repo orientation. Re-check live tool availability, Git status, and any user-specific `.env`/`config.yaml` settings before changing execution behavior.
