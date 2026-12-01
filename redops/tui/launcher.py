"""Start the OpenTUI front end (TypeScript on Bun) against this Python runtime.

``redops tui`` and ``python -m redops.tui`` both come here. The front end is run from
the operator's current directory (so relative scope files and data paths mean what they
meant on the command line); only the script path points into the package. It starts
``python -m redops.tui.bridge`` with the same interpreter that launched it, via REDOPS_PYTHON.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

FRONTEND = Path(__file__).resolve().parent / "opentui"
MIN_BUN = (1, 3, 14)


class LauncherError(RuntimeError):
    """The front end cannot be started; the message says how to fix it."""


def _bun_version(bun: str) -> tuple[int, ...]:
    out = subprocess.run([bun, "--version"], capture_output=True, text=True, timeout=20).stdout.strip()
    return tuple(int(p) for p in out.split(".")[:3] if p.isdigit())


def check(frontend: Path = FRONTEND, which=shutil.which) -> list[str]:
    """Command line that would start the front end, or raise LauncherError saying what is missing."""
    entry = frontend / "src" / "index.ts"
    if not entry.is_file():
        raise LauncherError(f"The OpenTUI front end is missing from this install ({entry}).")
    bun = which("bun")
    if bun is None:
        raise LauncherError("The TUI needs Bun (>= %s.%s.%s), which was not found on PATH. "
                            "Install it from https://bun.sh and try again." % MIN_BUN)
    try:
        version = _bun_version(bun)
    except Exception as exc:  # pragma: no cover - a broken bun binary
        raise LauncherError(f"Could not run `{bun} --version`: {exc}") from exc
    if version < MIN_BUN:
        raise LauncherError("The TUI needs Bun >= %s.%s.%s; found %s." % (*MIN_BUN, ".".join(map(str, version))))
    if not (frontend / "node_modules" / "@opentui" / "core").is_dir():
        raise LauncherError("The TUI's JavaScript packages are not installed. Run once:\n"
                            f"  cd {frontend} && bun install --frozen-lockfile")
    return [bun, str(entry)]


def launch() -> int:
    try:
        cmd = check()
    except LauncherError as exc:
        print(f"redops tui: {exc}", file=sys.stderr)
        return 1
    if not sys.stdout.isatty():
        print("redops tui: needs an interactive terminal.", file=sys.stderr)
        return 1
    env = dict(os.environ, REDOPS_PYTHON=sys.executable)
    return subprocess.call(cmd, env=env)
