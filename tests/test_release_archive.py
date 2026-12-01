"""The release archive contains only allowlisted files and the inspector catches bad ones."""
from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("release_archive", REPO_ROOT / "scripts" / "release_archive.py")
ra = importlib.util.module_from_spec(_spec)
sys.modules["release_archive"] = ra
_spec.loader.exec_module(ra)

BAD = [
    "redops.sqlite3", "data/engagement.db", "operator.log.jsonl", "redops/redops.sqlite3-wal",
    "acme-2026-09-09T09_42_23Z.json", "acme-2026-09-09T09_42_23Z.json:Zone.Identifier",
    "report_acme.json", ".env", "secrets/server.pem", "redops/__pycache__/x.cpython-313.pyc",
    ".scratch/issues/01.md", ".git/config", "unlisted_notes.txt",
]
GOOD = ["redops/core/policy.py", "tests/test_x.py", "docs/adr/0001-x.md", "README.md",
        "pyproject.toml", ".env.example", "dvwa_scope.yaml", ".github/workflows/ci.yml"]


def test_inspector_flags_prohibited_and_unlisted_files():
    assert ra.violations(BAD) == BAD
    assert ra.violations(GOOD) == []


@pytest.mark.parametrize("suffix", [".zip", ".tar.gz"])
def test_inspect_catches_a_tainted_archive(tmp_path, suffix):
    src = tmp_path / "x.sqlite3"
    src.write_bytes(b"SQLite format 3")
    scan = tmp_path / "acme-2026-09-09T09_42_23Z.json"
    scan.write_text("{}")
    out = tmp_path / f"bad{suffix}"
    if suffix == ".zip":
        with zipfile.ZipFile(out, "w") as z:
            z.write(src, "redops/redops.sqlite3")
            z.write(scan, scan.name)
    else:
        with tarfile.open(out, "w:gz") as t:
            t.add(src, arcname="redops/redops.sqlite3")
            t.add(scan, arcname=scan.name)
    assert ra.violations(ra.archive_members(out)) == ["redops/redops.sqlite3", scan.name]
    assert ra.main(["inspect", str(out)]) == 1


@pytest.mark.skipif(shutil.which("git") is None or not (REPO_ROOT / ".git").exists(), reason="not a git checkout")
@pytest.mark.parametrize("name", ["rel.zip", "rel.tar.gz"])
def test_built_archive_of_this_repo_is_clean(tmp_path, name):
    out = tmp_path / name
    files = ra.build(out)
    members = ra.archive_members(out)
    assert sorted(members) == sorted(files)
    assert ra.violations(members) == []
    assert "pyproject.toml" in members and "redops/main.py" in members
    assert ra.main(["inspect", str(out)]) == 0


def test_build_script_runs_as_a_command(tmp_path):
    if shutil.which("git") is None or not (REPO_ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    out = tmp_path / "r.zip"
    r = subprocess.run([sys.executable, str(REPO_ROOT / "scripts" / "release_archive.py"), "build", "--out", str(out)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert out.exists()
