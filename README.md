# RedOps


                
                 
RedOps orchestrates **authorized** penetration-testing engagements: a kill-chain pipeline (recon, scanning, vulnerability analysis, exploitation) against a scope-gated target, with operator approval at destructive steps. A deterministic policy engine decides what runs; an LLM may only propose (see `docs/adr/0001-single-policy-enforcement-point.md`).

Only use it against systems you are explicitly authorized to test.

## Requirements

- Python **3.12 or 3.13** (CI runs both).
- For real scans, the external tools you intend to use on `PATH` (`rustscan` for port scanning, with `nmap` alongside it for service and version detection, plus `httpx` (ProjectDiscovery, not the Python package), `sqlmap`, `ffuf`; `naabu`, `gobuster`, `gau` and `katana` are optional alternates). Adapters report a capability as unavailable when its tool is missing; tests do not need them. `redops tools check` shows what is present and `redops tools install` installs the pinned, checksum-verified releases (see `docs/tool-install.md`); the `Dockerfile` does it for you. To add your own tools and workflows as YAML files, see `docs/extensibility.md`.
- Optional: a local Ollama server or a cloud LLM key (see Configuration).

## Install

```bash
python -m venv .venv
. .venv/bin/activate
pip install -c constraints.txt -e ".[dev]"   # constraints.txt pins the versions CI verifies
redops --help
```

Without `-c constraints.txt` you get the newest dependencies that satisfy `pyproject.toml`, which may not be tested.

## Configuration

Copy `.env.example` to `.env` (git-ignored) and fill in only what you use. Settings use the `REDOPS_` prefix and are defined in `redops/config/settings.py`; optional `config.yaml` overrides nested settings (budget, planner, memory paths). Never commit `.env`, databases, ledgers, or scan/scope exports.

Scope is a YAML file (see `localhost_scope.yaml`): `domains`, `cidr_ranges`, `allowed_ports`.

## Use

```bash
redops plan  --target app.example --scope scope.yaml     # preview, sends nothing
redops start --target app.example --scope scope.yaml     # shows the plan, asks to confirm active probes
redops db-status                                         # stores, schema versions, integrity
redops start --target app.example --scope scope.yaml --no-llm   # no model is called (docs/no-llm-mode.md)
redops report --engagement-id eng-1a2b3c4d               # report.md + findings.json (docs/handoff-report.md)
redops tui                                               # operator TUI, with its own NO-LLM MODE switch on the new-run form (needs Bun; see docs/tui.md)
redops start --target app.example --scope scope.yaml --workflow my.yaml --workflow-option web_ports=80,8080   # a workflow file (docs/workflows.md)
redops start --target app.example --scope scope.yaml --knowledge error-based-sqli   # notes for the model (docs/knowledge-packs.md)
redops workflow list|validate|proposals|approve|reject   # workflow files and model proposals
redops knowledge list|show|import                        # knowledge packs
```

`start` refuses to run active probes without confirmation (`--yes` or an interactive prompt). A run with partial, failed, cancelled or degraded parts is reported as `INCOMPLETE`, never as complete. Each run writes `engagements/<id>/report.md` (for a person picking the work up, with a **Not covered** list), `findings.json` and `summary.json`. Findings the model suggests are listed apart, as unconfirmed, and only when they cite tool-confirmed findings (`docs/finding-suggestions.md`). More: `docs/extensibility.md`, `docs/handoff-report.md`, `docs/no-llm-mode.md`, `docs/operator-view.md`, `docs/persistence.md`, `docs/llm-budget.md`, `docs/audit-ledger.md`.

## Test and check

```bash
python -m pytest tests -q        # offline; no external tools or network needed
ruff check redops tests scripts  # correctness lint
mypy                             # type check (see pyproject for the known-debt list)
python -m build                  # sdist + wheel
docker build -f Dockerfile.test -t redops-test . && docker run --rm redops-test
(cd redops/tui/opentui && bun install --frozen-lockfile && bunx tsc --noEmit && bun test)   # TUI front end
```

CI (`.github/workflows/ci.yml`) runs all of the above on pull requests and on `main`.

## Releases

Release archives are built from an allowlist, never by zipping a working directory:

```bash
python scripts/release_archive.py build --out dist/redops-src.zip
python scripts/release_archive.py inspect dist/redops-src.zip   # fails on databases, ledgers, scan/scope exports, secrets
```

Record changes in `CHANGELOG.md` and bump `version` in `pyproject.toml`. To refresh pinned versions run `scripts/update_constraints.sh`.

## Known limitations

- Type checking covers most modules; the rest are listed in `pyproject.toml` as known debt.
- Lint is a correctness-only gate for now (unused-import cleanup is pending).
- There is no cross-store transaction between the engagement and kernel SQLite stores.
- Replay records only executed operations.
- `constraints.txt` is generated on Python 3.13; Python 3.12 is exercised in CI but not pinned separately.
