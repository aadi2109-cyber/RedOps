"""Fail if runtime data or scan exports are tracked in the repository.

Runtime databases, scope/scan exports and download metadata must never be
committed or shipped; see ticket 12 (packaging, CI, and artifact hygiene).
"""
from __future__ import annotations

import fnmatch
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent

PROHIBITED_PATTERNS = [
    "*.sqlite3",
    "*.sqlite3-*",
    "*.db",
    "*.jsonl",
    "*.log",
    "*:Zone.Identifier",
    ".env",
    "report_*.json",
    # Timestamped scan/scope exports, e.g. "<target>-2026-09-09T09_42_23Z.json"
    "*-[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*.json",
]


def _tracked_files() -> list[str]:
    if shutil.which("git") is None or not (REPO_ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    out = subprocess.run(
        ["git", "ls-files", "-z"], cwd=REPO_ROOT, capture_output=True, check=True,
    ).stdout.decode()
    return [p for p in out.split("\0") if p]


def prohibited(paths: list[str]) -> list[str]:
    return [
        p for p in paths
        if any(fnmatch.fnmatch(Path(p).name, pat) for pat in PROHIBITED_PATTERNS)
    ]


def test_patterns_catch_known_bad_artifacts():
    bad = [
        "redops.sqlite3",
        "data/redops.sqlite3-wal",
        "acme-2026-09-09T09_42_23Z.json",
        "acme-2026-09-09T09_42_23Z.json:Zone.Identifier",
        "operator.log.jsonl",
    ]
    good = ["redops/core/policy.py", "dvwa_scope.yaml", "docs/adr/0001-single-policy-enforcement-point.md"]
    assert prohibited(bad) == bad
    assert prohibited(good) == []


def test_no_prohibited_artifacts_tracked():
    assert prohibited(_tracked_files()) == []
