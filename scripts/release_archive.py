#!/usr/bin/env python3
"""Build and inspect release archives from an explicit allowlist.

Only tracked files that match ALLOWED and do not match PROHIBITED go into the
archive. ``inspect_archive`` re-checks a finished archive so a mistake in the
build step (or a hand-made zip) is caught before anything is shipped.

    python scripts/release_archive.py build --out dist/redops-src.zip
    python scripts/release_archive.py inspect dist/redops-src.zip
"""
from __future__ import annotations

import argparse
import fnmatch
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

REPO_ROOT = Path(__file__).resolve().parent.parent

# Directories (recursive) and top-level files that may ship.
ALLOWED_DIRS = ("redops/", "tests/", "docs/", "scripts/", ".github/")
ALLOWED_FILES = frozenset({
    "README.md", "CHANGELOG.md", "GLOSSARY.md", "CLAUDE.md",
    "pyproject.toml", "constraints.txt",
    "Dockerfile.test", ".dockerignore", ".gitignore", ".env.example",
    "dvwa_scope.yaml", "localhost_scope.yaml",
})

# Never ship these, wherever they appear (matched on the file name).
PROHIBITED_NAMES = (
    "*.sqlite3", "*.sqlite3-*", "*.sqlite", "*.db", "*.jsonl", "*.log",
    "*:Zone.Identifier", ".env", ".env.*", "report_*.json",
    "*.pem", "*.key", "id_rsa*", "*.pyc", "*.pyo",
    # Timestamped scan/scope exports, e.g. "<target>-2026-09-09T09_42_23Z.json"
    "*-[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*.json",
)
# ...except the documented template.
PROHIBITED_EXCEPTIONS = frozenset({".env.example"})
PROHIBITED_DIRS = ("__pycache__", ".git", ".claude", ".scratch", "data", "test_reports",
                   "agent_context_files", "node_modules", ".redops-venv", ".redops-venv-linux", "venv", ".venv")


def is_prohibited(path: str) -> bool:
    p = PurePosixPath(path)
    if p.name in PROHIBITED_EXCEPTIONS:
        return False
    if any(part in PROHIBITED_DIRS for part in p.parts[:-1]):
        return True
    return any(fnmatch.fnmatch(p.name, pat) for pat in PROHIBITED_NAMES)


def is_allowed(path: str) -> bool:
    return not is_prohibited(path) and (path in ALLOWED_FILES or path.startswith(ALLOWED_DIRS))


def violations(paths: list[str]) -> list[str]:
    """Paths in a bundle that must not be there: prohibited, or not on the allowlist."""
    return [p for p in paths if not is_allowed(p.removeprefix("./"))]


def tracked_files(root: Path = REPO_ROOT) -> list[str]:
    out = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True).stdout.decode()
    return [p for p in out.split("\0") if p]


def archive_members(path: Path) -> list[str]:
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as z:
            return [n for n in z.namelist() if not n.endswith("/")]
    with tarfile.open(path) as t:
        return [m.name for m in t.getmembers() if m.isfile()]


def build(out: Path, root: Path = REPO_ROOT) -> list[str]:
    files = sorted(p for p in tracked_files(root) if is_allowed(p) and (root / p).is_file())
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.suffix == ".zip":
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            for p in files:
                z.write(root / p, p)
    else:
        with tarfile.open(out, "w:gz") as t:
            for p in files:
                t.add(root / p, arcname=p)
    bad = violations(archive_members(out))
    if bad:
        out.unlink()
        raise SystemExit(f"refusing to ship archive; prohibited/unlisted files: {bad}")
    return files


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--out", type=Path, required=True)
    i = sub.add_parser("inspect")
    i.add_argument("archive", type=Path)
    args = ap.parse_args(argv)
    if args.cmd == "build":
        files = build(args.out)
        print(f"wrote {args.out} ({len(files)} files)")
        return 0
    bad = violations(archive_members(args.archive))
    if bad:
        print("PROHIBITED OR UNLISTED FILES:", *bad, sep="\n  ", file=sys.stderr)
        return 1
    print(f"{args.archive}: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
