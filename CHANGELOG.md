# Changelog

Release notes follow [Keep a Changelog](https://keepachangelog.com/): add a line under **Unreleased** in every PR
(`Added`, `Changed`, `Fixed`, `Security`), and rename it to the version and date when releasing.
Bump `version` in `pyproject.toml` in the same commit.

## Unreleased

### Added
- Scan first: with an LLM configured, a deterministic `port_scan` now runs before the first LLM call, and the LLM
  plans from its results. Uses `rustscan` when installed (then `nmap -sV` on only the open ports, if nmap is present),
  otherwise `nmap`. It is an ordinary task: scope-checked, gated and audited, and skipped (with the reason logged)
  when the runbook, target type or OPSEC level does not permit a port scan. New `priority` on `ToolMetadata`.
- Operator TUI rebuilt on OpenTUI (Bun) from the design reference: Cockpit, Stream, Scope and Audit pages and the plan
  modal, talking to the Python runtime through `redops/tui/bridge.py`. New `redops tui` command; see `docs/tui.md`.
- MVP hardening: task contract, LLM budget enforcement, evidence/replay provenance, persistence
  (migrations, integrity, backup/restore), operator plan preview and confirmation, status classification.
- Packaging: `pyproject.toml`, `constraints.txt`, CI, release-archive allowlist and inspector.

### Fixed
- TUI kill chain now matches the engagement's real stages: phases with nothing to run for the target type (recon on an
  IP) are no longer listed, the gated phases are the ones the plan shows, a gate the operator already answered no longer
  shows as pending, and a declined phase reads DECLINED instead of DONE. Objective stream lines name the objective,
  findings with no playbook are no longer listed as investigations, and the written report path is shown.

### Removed
- The Textual TUI (`redops/tui/app.py`) and the `textual` dependency.
