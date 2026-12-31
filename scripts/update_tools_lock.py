#!/usr/bin/env python3
"""Pin each tool in redops/toolchain/tools.lock.json to a release, with checksums taken from the project itself.

For every tool the script:
  1. picks the version (``--version NAME=X.Y.Z``, else the latest GitHub release; entries that are already pinned
     keep their version unless ``--upgrade`` is given),
  2. reads the project's own published ``<name>_<version>_checksums.txt`` for the release,
  3. downloads each linux asset and checks that its SHA-256 equals the published one,
  4. writes the version, URLs and hashes into the lock.

Nothing is written for a tool if any step disagrees; the other tools are still updated and the exit code is 1.
Run by .github/workflows/update-tools-lock.yml, which opens a pull request with the result for review.

Tools in ``HAND_PINNED`` (below) cannot be pinned this way. They are skipped, with the reason printed, unless you name
them on the command line; they are never moved by ``--upgrade`` or by the weekly run.

    python scripts/update_tools_lock.py [--upgrade] [--version httpx=1.6.9] [NAME ...]

NOTE on ``rustscan``: its release pipeline (houseabsolute/actions-rust-release) does not publish a combined
``<name>_<version>_checksums.txt`` the way the ProjectDiscovery tools above do -- it uploads one
``<target>-rustscan.tar.gz`` plus a matching ``<target>-rustscan.tar.gz.sha256`` per platform, so this script's
``pin_tool()`` cannot pin or re-pin it automatically (it will fail with "is not in the project's checksums file").
The current rustscan entry was verified by hand: each asset was downloaded and its SHA-256 checked against the
project's own per-asset ``.sha256`` file for that release. Pin a newer rustscan version the same way, or teach
``pin_tool()`` a second checksum convention, before trying ``--upgrade`` on it.

NOTE on ``amass``: its release pipeline publishes ``amass_checksums.txt`` (no version in the name), not
``amass_<version>_checksums.txt``, so ``pin_tool()`` cannot pin or re-pin it automatically either (same failure
mode as rustscan, different reason). More importantly, do not blindly ``--upgrade`` this one even by hand: the
GitHub "latest" release is v5.x, a from-scratch rewrite with a different CLI (``enum`` now needs a separate
collection engine; there is no plain ``-o <file>`` flag, so it exits immediately with "flag provided but not
defined: -o"). ``AmassAdapter`` targets the old v3/v4 CLI, so the entry is intentionally pinned to v4.2.0 (the
last v4 release) rather than latest, verified by hand against the project's own ``amass_checksums.txt``. Re-pin
to v5 only after ``AmassAdapter`` is rewritten for the new engine-based CLI.

NOTE on ``naabu`` and ``katana``: both ProjectDiscovery tools, but each uses yet another checksum
filename template -- ``<name>-checksums.txt`` for naabu, ``<name>-<version>-checksums.txt`` for
katana (neither is ``<name>_<version>_checksums.txt``), so ``pin_tool()`` cannot pin either
automatically. Verified by hand against those files instead.

NOTE on ``dalfox``: its release pipeline uploads one ``<asset>.tar.gz`` plus a matching
``<asset>.tar.gz.sha256`` per platform (no combined checksums file) -- the same shape as
rustscan's convention, but under a different name (``dalfox-<version>-<target>.tar.gz`` vs.
rustscan's ``<target>-rustscan.tar.gz``), so ``pin_tool()`` cannot pin or re-pin it
automatically. Verified by hand: each asset was downloaded and its SHA-256 checked against
dalfox's own per-asset ``.sha256`` file for that release.

NOTE on ``feroxbuster``: deliberately not in this lock file. Its GitHub releases publish no
checksum file at all (no combined checksums file, no per-asset ``.sha256``, nothing), and its
Linux release has no arm64 build. Without a second, independent source to verify a download
against, pinning it here would mean trusting the raw download as-is, which defeats the point of
this file. Pin it only once the project publishes verifiable checksums, or build it from source
with ``cargo install feroxbuster`` (verified via Cargo's own package signing) instead.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Callable
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent.parent
LOCK = ROOT / "redops" / "toolchain" / "tools.lock.json"
PLATFORMS = ("linux-amd64", "linux-arm64")
_VERSION = re.compile(r"^[0-9][0-9A-Za-z.+_-]{0,31}$")

Fetch = Callable[[str], bytes]

# Tools whose releases this script's convention (<name>_<version>_linux_<arch>.<archive> plus
# <name>_<version>_checksums.txt) does not fit, or that must not follow "latest". Each was pinned by hand against the
# project's own published checksums; see the NOTEs above. Skipped unless named explicitly.
HAND_PINNED = {
    "rustscan": "publishes one .sha256 file per asset, not a combined checksums file",
    "amass": "its latest release (v5) is a rewrite with a different CLI that AmassAdapter does not support; "
             "kept on v4.2.0 until the adapter is rewritten",
    "gobuster": "its assets are named gobuster_Linux_x86_64.tar.gz, without the version",
    "naabu": "its checksums file is named naabu-checksums.txt, not naabu_<version>_checksums.txt",
    "katana": "its checksums file is named katana-<version>-checksums.txt, not katana_<version>_checksums.txt",
    "dalfox": "publishes one .sha256 file per asset, not a combined checksums file",
}


def fetch(url: str) -> bytes:
    headers = {"User-Agent": "redops-update-tools-lock"}
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"          # only ever sent to the API host
    with urlopen(Request(url, headers=headers), timeout=120) as resp:    # noqa: S310 - https URLs built below
        return resp.read()


def latest_version(repo: str, get: Fetch) -> str:
    tag = json.loads(get(f"https://api.github.com/repos/{repo}/releases/latest"))["tag_name"]
    version = str(tag).lstrip("v")
    if not _VERSION.match(version):
        raise ValueError(f"{repo}: the latest release tag {tag!r} is not a plain version")
    return version


def parse_checksums(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            out[parts[1].lstrip("*")] = parts[0]
    return out


def pin_tool(name: str, entry: dict, version: str, get: Fetch) -> dict:
    """The entry with its version and assets filled in. Raises ValueError on any disagreement."""
    repo, archive = entry["repo"], entry["archive"]
    base = f"https://github.com/{repo}/releases/download/v{version}"
    published = parse_checksums(get(f"{base}/{name}_{version}_checksums.txt").decode("utf-8", "replace"))
    assets: dict[str, dict] = {}
    for plat in PLATFORMS:
        asset = f"{name}_{version}_{plat.replace('-', '_')}.{archive}"
        if asset not in published:
            raise ValueError(f"{name}: {asset} is not in the project's checksums file")
        data = get(f"{base}/{asset}")
        actual = hashlib.sha256(data).hexdigest()
        if actual != published[asset]:
            raise ValueError(f"{name}: {asset}: downloaded {actual}, project publishes {published[asset]}")
        assets[plat] = {"url": f"{base}/{asset}", "sha256": actual}
    return {**{k: v for k, v in entry.items() if k not in ("version", "assets")}, "version": version, "assets": assets}


def update(lock: dict, names: list[str], versions: dict[str, str], upgrade: bool, get: Fetch) -> tuple[dict, list[str]]:
    errors: list[str] = []
    tools = dict(lock["tools"])
    for name in names or list(tools):
        entry = tools[name]
        if name in HAND_PINNED and name not in names and name not in versions:
            print(f"{name}: skipped, pinned by hand ({HAND_PINNED[name]})")
            continue
        pinned = bool(entry.get("version"))
        if pinned and not upgrade and name not in versions:
            continue
        try:
            version = versions.get(name) or latest_version(entry["repo"], get)
            if pinned and version == entry["version"]:
                continue
            tools[name] = pin_tool(name, entry, version, get)
            print(f"{name}: pinned {version}")
        except Exception as exc:                          # noqa: BLE001 - one tool failing must not hide the others
            errors.append(f"{name}: {exc}")
    return {**lock, "tools": tools}, errors


def main(argv: list[str] | None = None, get: Fetch = fetch) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("names", nargs="*", help="tools to update (default: all)")
    ap.add_argument("--upgrade", action="store_true", help="move already pinned tools to the latest release")
    ap.add_argument("--version", action="append", default=[], metavar="NAME=X.Y.Z", help="pin this exact version")
    ap.add_argument("--lock", type=Path, default=LOCK)
    args = ap.parse_args(argv)
    versions: dict[str, str] = {}
    for item in args.version:
        name, _, ver = item.partition("=")
        if not _VERSION.match(ver):
            ap.error(f"--version {item!r}: expected NAME=X.Y.Z")
        versions[name] = ver
    lock = json.loads(args.lock.read_text(encoding="utf-8"))
    unknown = [n for n in [*args.names, *versions] if n not in lock["tools"]]
    if unknown:
        ap.error(f"not in the lock: {', '.join(unknown)}")
    new, errors = update(lock, args.names, versions, args.upgrade, get)
    args.lock.write_text(json.dumps(new, indent=2) + "\n", encoding="utf-8")
    for line in errors:
        print(f"FAILED {line}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
