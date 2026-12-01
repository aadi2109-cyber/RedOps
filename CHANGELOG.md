# Changelog

Release notes follow [Keep a Changelog](https://keepachangelog.com/): add a line under **Unreleased** in every PR
(`Added`, `Changed`, `Fixed`, `Security`), and rename it to the version and date when releasing.
Bump `version` in `pyproject.toml` in the same commit.

## Unreleased

### Added
- MVP hardening: task contract, LLM budget enforcement, evidence/replay provenance, persistence
  (migrations, integrity, backup/restore), operator plan preview and confirmation, status classification.
- Packaging: `pyproject.toml`, `constraints.txt`, CI, release-archive allowlist and inspector.
