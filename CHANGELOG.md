# Changelog

Release notes follow [Keep a Changelog](https://keepachangelog.com/): add a line under **Unreleased** in every PR
(`Added`, `Changed`, `Fixed`, `Security`), and rename it to the version and date when releasing.
Bump `version` in `pyproject.toml` in the same commit.

## Unreleased

### Added
- Operator TUI rebuilt on OpenTUI (Bun) from the design reference: Cockpit, Stream, Scope and Audit pages and the plan
  modal, talking to the Python runtime through `redops/tui/bridge.py`. New `redops tui` command; see `docs/tui.md`.
- MVP hardening: task contract, LLM budget enforcement, evidence/replay provenance, persistence
  (migrations, integrity, backup/restore), operator plan preview and confirmation, status classification.
- Packaging: `pyproject.toml`, `constraints.txt`, CI, release-archive allowlist and inspector.

### Removed
- The Textual TUI (`redops/tui/app.py`) and the `textual` dependency.
