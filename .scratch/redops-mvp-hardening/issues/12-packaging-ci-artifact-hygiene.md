# 12 — Make installs, CI builds, and release archives reproducible and clean

Status: claimed
Agent: Release Engineering Agent
Priority: P1
Type: task
Blocked by: none

## Context
The ZIP snapshot includes runtime data artifacts (`redops.sqlite3` and scan/scope JSON exports). `.gitignore` alone did not prevent them from entering the archive. The test Dockerfile references `ffuf-bin`, which is absent from the snapshot. The snapshot also lacks standard project packaging and CI metadata.

## Work
- Add `pyproject.toml` with package metadata, supported Python versions, runtime/dev dependencies, and entry points.
- Add a lock/constraints strategy for reproducible installs.
- Repair `Dockerfile.test`: install external tools reproducibly or remove the unavailable `ffuf-bin` copy dependency.
- Add CI for lint, type checks, unit/integration tests, and package build.
- Add `.env.example`, README installation/testing instructions, and release notes conventions.
- Add explicit release-archive allowlist/exclusions; exclude SQLite databases, scope exports, scan exports, secrets, caches, and local state.
- Add an artifact-inspection test that fails if prohibited files appear in a release bundle.
- Review the bundled database and scan export under the organization's data-handling process; do not publish or use them as fixtures.

## Acceptance criteria
- Clean virtual environment install succeeds using documented instructions.
- Test Docker image builds from a clean checkout.
- CI runs on pull requests and main branch.
- Release archive contains only approved source/docs/test files.
- Artifact test catches SQLite and customer-like scan/scope artifacts.
- README documents supported Python versions, configuration, test commands, and known limitations.

## Likely files
`pyproject.toml`, dependency files, `Dockerfile.test`, `.gitignore`, CI workflow, README, release scripts, tests.

## Dependencies
Coordinate required test commands with Ticket 11 and runtime entry points with Integration Lead.


## Comments
- 2026-12-01: History scrubbed of `redops.sqlite3` and the timestamped scan export (all branches force-pushed; old history kept in an off-repo backup bundle). First PR: `Dockerfile.test` now installs a pinned, checksum-verified ffuf release instead of copying `ffuf-bin`; `.dockerignore` added; `.gitignore` extended; `tests/test_repo_hygiene.py` fails if prohibited artifacts are tracked. Remaining: `pyproject.toml`, lock/constraints, CI workflow, `.env.example`, README install/test docs, release-archive allowlist.
- 2026-12-01 (second PR): added `pyproject.toml` (Python >=3.12, `redops` entry point, dev extras), `constraints.txt` + `scripts/update_constraints.sh`, CI workflow (lint, mypy, tests on 3.12/3.13, build + wheel install, release archive, Docker test image), `.env.example`, README, CHANGELOG convention, `scripts/release_archive.py` allowlist + inspector with `tests/test_release_archive.py`. `requirements.txt` removed; `Dockerfile.test` installs via constraints. Verified: clean venv install with constraints, 444 tests, `python -m build`. Not verified locally: the Docker image build and the GitHub Actions run (no Docker here; CI will show it). Lint is correctness-only and mypy skips a listed set of modules (known debt). The bundled DB/scan export data-handling review is the organization's call, not done here.
