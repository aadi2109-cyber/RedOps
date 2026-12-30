"""
lock.py — the pinned list of external tool binaries (``tools.lock.json``).

Each entry names a release asset per platform and its SHA-256. The installer refuses to install an entry that has
no hash for the current platform, and never installs from a URL the lock does not contain. The lock is data: the
file is parsed strictly and every URL is checked against an allowlist of hosts before anything is downloaded.
"""
from __future__ import annotations

import json
import platform
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

LOCK_PATH = Path(__file__).with_name("tools.lock.json")

# Release assets are served from these hosts (github.com redirects to the second).
ALLOWED_HOSTS = frozenset({"github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"})
_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_MEMBER = re.compile(r"^[A-Za-z0-9._-]+$")          # one file name: no directory parts
_VERSION = re.compile(r"^[0-9][0-9A-Za-z.+_-]{0,31}$")
ARCHIVES = ("tar.gz", "zip")
PLATFORMS = ("linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64")


class LockError(ValueError):
    pass


@dataclass(frozen=True)
class Asset:
    url: str
    sha256: str


@dataclass(frozen=True)
class ToolPin:
    name: str                    # the entry's name (what `redops tools install NAME` takes)
    binary: str                  # file name placed in the bin directory
    repo: str                    # owner/repo the releases come from (documentation, and what the updater reads)
    version: str                 # "" while the entry is not pinned yet
    archive: str                 # tar.gz | zip
    member: str                  # file name inside the archive
    assets: dict[str, Asset] = field(default_factory=dict)       # platform -> asset

    @property
    def pinned(self) -> bool:
        return bool(self.version and self.assets)

    def asset_for(self, plat: str) -> Asset | None:
        return self.assets.get(plat)


def current_platform() -> str:
    system = {"Linux": "linux", "Darwin": "darwin"}.get(platform.system(), platform.system().lower())
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine, machine)
    return f"{system}-{arch}"


def _check_url(name: str, plat: str, url: object) -> str:
    if not isinstance(url, str):
        raise LockError(f"{name}: {plat}: url must be a string")
    parts = urlparse(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS or parts.port or parts.username:
        raise LockError(f"{name}: {plat}: url must be https on one of {', '.join(sorted(ALLOWED_HOSTS))}")
    return url


def parse(data: object, source: str = "tools.lock.json") -> dict[str, ToolPin]:
    if not isinstance(data, dict) or data.get("schema") != 1 or not isinstance(data.get("tools"), dict):
        raise LockError(f"{source}: expected an object with \"schema\": 1 and a \"tools\" object")
    pins: dict[str, ToolPin] = {}
    for name, raw in data["tools"].items():
        if not isinstance(name, str) or not _NAME.match(name):
            raise LockError(f"{source}: {name!r} is not a valid tool name")
        if not isinstance(raw, dict):
            raise LockError(f"{source}: {name}: must be an object")
        unknown = set(raw) - {"binary", "repo", "version", "archive", "member", "assets"}
        if unknown:
            raise LockError(f"{source}: {name}: unknown keys {sorted(unknown)}")
        binary = raw.get("binary", name)
        member = raw.get("member", binary)
        if not isinstance(binary, str) or not _MEMBER.match(binary):
            raise LockError(f"{source}: {name}: binary must be a plain file name")
        if not isinstance(member, str) or not _MEMBER.match(member):
            raise LockError(f"{source}: {name}: member must be a plain file name")
        repo = raw.get("repo", "")
        if not isinstance(repo, str) or not re.match(r"^[\w.-]+/[\w.-]+$", repo):
            raise LockError(f"{source}: {name}: repo must be owner/name")
        version = raw.get("version", "")
        if version != "" and (not isinstance(version, str) or not _VERSION.match(version)):
            raise LockError(f"{source}: {name}: version {version!r} is not valid")
        archive = raw.get("archive")
        if not isinstance(archive, str) or archive not in ARCHIVES:
            raise LockError(f"{source}: {name}: archive must be one of {', '.join(ARCHIVES)}")
        assets: dict[str, Asset] = {}
        raw_assets = raw.get("assets", {})
        if not isinstance(raw_assets, dict):
            raise LockError(f"{source}: {name}: assets must be an object")
        for plat, item in raw_assets.items():
            if plat not in PLATFORMS:
                raise LockError(f"{source}: {name}: unknown platform {plat!r}")
            if not isinstance(item, dict) or set(item) != {"url", "sha256"}:
                raise LockError(f"{source}: {name}: {plat}: needs exactly url and sha256")
            sha = item["sha256"]
            if not isinstance(sha, str) or not _SHA256.match(sha):
                raise LockError(f"{source}: {name}: {plat}: sha256 must be 64 lowercase hex digits")
            assets[plat] = Asset(_check_url(name, plat, item["url"]), sha)
        if assets and not version:
            raise LockError(f"{source}: {name}: has assets but no version")
        pins[name] = ToolPin(name, binary, repo, version, archive, member, assets)
    return pins


def load(path: Path | None = None) -> dict[str, ToolPin]:
    path = path or LOCK_PATH
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise LockError(f"{path}: cannot read the lock file: {exc}") from exc
    return parse(data, str(path))
