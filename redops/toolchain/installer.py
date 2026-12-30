"""
installer.py — download a pinned release, verify its SHA-256, and install one binary.

The download is held in a temporary file and its hash is checked **before** the archive is opened. Only the one
member the lock names is extracted, by name (no paths from the archive are used), into the bin directory with mode
0755, replacing any earlier copy atomically. A hash mismatch, a missing member or an unexpected host installs nothing.
"""
from __future__ import annotations

import hashlib
import io
import os
import shutil
import stat
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from redops.toolchain.lock import ALLOWED_HOSTS, Asset, ToolPin, current_platform

MAX_DOWNLOAD_BYTES = 200 * 1024 * 1024
MAX_MEMBER_BYTES = 400 * 1024 * 1024
TIMEOUT_S = 120

Fetch = Callable[[str], bytes]


class InstallError(RuntimeError):
    pass


def bin_dir() -> Path:
    override = os.environ.get("REDOPS_BIN_DIR")
    return Path(override).expanduser() if override else Path.home() / ".redops" / "bin"


def ensure_tool_path() -> None:
    """Put the bin directory at the front of PATH for this process, so discovery and every adapter find the tools
    ``redops tools install`` put there."""
    directory = str(bin_dir())
    parts = os.environ.get("PATH", "").split(os.pathsep)
    if directory not in parts and Path(directory).is_dir():
        os.environ["PATH"] = os.pathsep.join([directory] + [p for p in parts if p])


class _SameHostsOnly(HTTPRedirectHandler):
    """A redirect may only go to another allowed release host, over https."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):   # type: ignore[no-untyped-def]
        parts = urlparse(newurl)
        if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
            raise InstallError(f"refusing a redirect to {parts.hostname or newurl!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url: str) -> bytes:
    opener = build_opener(_SameHostsOnly)
    req = Request(url, headers={"User-Agent": "redops-tools-install"})
    try:
        with opener.open(req, timeout=TIMEOUT_S) as resp:
            data = resp.read(MAX_DOWNLOAD_BYTES + 1)
    except InstallError:
        raise
    except Exception as exc:                                 # noqa: BLE001 - reported as one line
        raise InstallError(f"download failed: {type(exc).__name__}: {exc}") from exc
    if len(data) > MAX_DOWNLOAD_BYTES:
        raise InstallError(f"download is larger than {MAX_DOWNLOAD_BYTES // (1024 * 1024)} MB")
    return data


def _extract(data: bytes, archive: str, member: str) -> bytes:
    try:
        if archive == "zip":
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                matches = [i for i in zf.infolist() if not i.is_dir() and Path(i.filename).name == member]
                if len(matches) != 1:
                    raise InstallError(f"the archive has {len(matches)} files named {member!r}, expected 1")
                if matches[0].file_size > MAX_MEMBER_BYTES:
                    raise InstallError(f"{member} is unreasonably large")
                return zf.read(matches[0])
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
            matches_t = [m for m in tf.getmembers() if m.isfile() and Path(m.name).name == member]
            if len(matches_t) != 1:
                raise InstallError(f"the archive has {len(matches_t)} files named {member!r}, expected 1")
            if matches_t[0].size > MAX_MEMBER_BYTES:
                raise InstallError(f"{member} is unreasonably large")
            handle = tf.extractfile(matches_t[0])
            if handle is None:
                raise InstallError(f"{member} cannot be read from the archive")
            return handle.read()
    except (tarfile.TarError, zipfile.BadZipFile, EOFError, OSError) as exc:
        raise InstallError(f"the archive cannot be read: {type(exc).__name__}: {exc}") from exc


@dataclass
class Result:
    name: str
    status: str            # installed | skipped | failed
    detail: str = ""
    path: Path | None = None


def install(pin: ToolPin, *, plat: str | None = None, fetcher: Fetch | None = None, directory: Path | None = None) -> Result:
    plat = plat or current_platform()
    fetcher = fetcher or fetch          # looked up at call time, so a test can replace the network
    if not pin.pinned:
        return Result(pin.name, "skipped", f"not pinned yet: no version and checksums in the lock "
                                           f"(maintainers: scripts/update_tools_lock.py {pin.name})")
    asset: Asset | None = pin.asset_for(plat)
    if asset is None:
        return Result(pin.name, "skipped", f"no release pinned for {plat}")
    target_dir = directory or bin_dir()
    try:
        data = fetcher(asset.url)
        digest = hashlib.sha256(data).hexdigest()
        if digest != asset.sha256:
            raise InstallError(f"checksum mismatch: the download is {digest}, the lock pins {asset.sha256}; "
                               "nothing was installed")
        payload = _extract(data, pin.archive, pin.member)
        target_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{pin.binary}.", dir=target_dir)
        try:
            with os.fdopen(fd, "wb") as tmp:
                tmp.write(payload)
            os.chmod(tmp_name, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
            final = target_dir / pin.binary
            os.replace(tmp_name, final)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
    except InstallError as exc:
        return Result(pin.name, "failed", str(exc))
    except OSError as exc:
        return Result(pin.name, "failed", f"cannot write to {target_dir}: {exc}")
    return Result(pin.name, "installed", f"{pin.version} ({plat})", final)


def which(binary: str, directory: Path | None = None) -> str | None:
    """Where the binary would be found: the bin directory first, then PATH."""
    candidate = (directory or bin_dir()) / binary
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return str(candidate)
    return shutil.which(binary)
