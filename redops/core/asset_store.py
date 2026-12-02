"""
asset_store.py — the engagement's copy of the target's client-side files.

JS, CSS, HTML and source maps captured by the proxy are kept so they can be
re-analyzed and so the same file is not reported twice. Layout:

* Files live under ``REDOPS_ASSET_DIR`` (default ``./data/assets``), one directory
  per engagement, named by the SHA-256 of what is written (content-addressed:
  ``<dir>/<engagement>/<ab>/<abcdef…>``). Directories are 0700 and files 0600.
* An index table, ``k_assets`` in the kernel store (persistence migration kernel
  v4), records host, URL, kind, content type, hashes, size, first/last seen and a
  version number that increases each time the same URL serves different content.

Safety rules (each has a test in tests/test_asset_store.py):

* **Masked at rest.** ``put`` masks secrets itself before writing; there is no way
  to store the original text. The index keeps the hash of the original so a changed
  file is still detected, but never the original bytes.
* **In-scope only.** The caller passes only target-host assets; third-party files
  are indexed (URL, kind, integrity attribute) and their bodies are never kept.
* **Bounded.** Per-file cap (5 MB) and per-engagement cap (500 MB, override with
  ``REDOPS_ASSET_MAX_ENGAGEMENT_MB``). Over the cap the file is indexed, not stored.
* **Inert.** Nothing in the store is ever executed, imported or rendered: files are
  written with a non-executable mode and only read back as text.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from redops.core.asset_analysis import mask_secrets
from redops.kernel.redaction import redact_string

MAX_FILE_BYTES = 5 * 1024 * 1024
DEFAULT_MAX_ENGAGEMENT_MB = 500
DEFAULT_ASSET_DIR = "./data/assets"

_DDL = (
    """
    CREATE TABLE IF NOT EXISTS k_assets (
        engagement_id   TEXT NOT NULL,
        url             TEXT NOT NULL,
        host            TEXT NOT NULL,
        kind            TEXT NOT NULL,
        content_type    TEXT NOT NULL DEFAULT '',
        original_sha256 TEXT NOT NULL DEFAULT '',
        stored_sha256   TEXT NOT NULL DEFAULT '',
        size            INTEGER NOT NULL DEFAULT 0,
        version         INTEGER NOT NULL DEFAULT 1,
        third_party     INTEGER NOT NULL DEFAULT 0,
        has_integrity   INTEGER NOT NULL DEFAULT 0,
        secrets_masked  INTEGER NOT NULL DEFAULT 0,
        endpoints       TEXT NOT NULL DEFAULT '[]',
        first_seen      TEXT NOT NULL,
        last_seen       TEXT NOT NULL,
        PRIMARY KEY (engagement_id, url, original_sha256)
    )
    """,
    "CREATE INDEX IF NOT EXISTS k_assets_stored ON k_assets(engagement_id, stored_sha256)",
)

_SAFE_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def asset_dir() -> Path:
    return Path(os.environ.get("REDOPS_ASSET_DIR", DEFAULT_ASSET_DIR)).expanduser().resolve()


def max_engagement_bytes() -> int:
    raw = os.environ.get("REDOPS_ASSET_MAX_ENGAGEMENT_MB", "")
    try:
        mb = int(raw) if raw.strip() else DEFAULT_MAX_ENGAGEMENT_MB
    except ValueError:
        mb = DEFAULT_MAX_ENGAGEMENT_MB
    return max(mb, 0) * 1024 * 1024


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _engagement_dirname(engagement_id: str) -> str:
    """A directory name that cannot escape the store, whatever the id contains."""
    eid = engagement_id or "_"
    return eid if _SAFE_ID.match(eid) else "e-" + _sha256(eid.encode("utf-8", "replace"))[:32]


def clean_url(url: str) -> str:
    """URL as indexed and reported: credentials and secret-looking query values removed."""
    return redact_string(url)[:2000]


@dataclass(frozen=True)
class StoredAsset:
    url: str
    kind: str
    status: str            # new | changed | unchanged | not_stored
    version: int
    original_sha256: str
    stored_sha256: str     # "" when the body was not written (cap reached)
    size: int
    secrets_masked: int


class AssetStore:
    def __init__(self, conn: sqlite3.Connection, root: Path,
                 max_bytes: int | None = None) -> None:
        self._conn = conn
        self._root = Path(root)
        self._max_bytes = max_engagement_bytes() if max_bytes is None else max_bytes
        for ddl in _DDL:
            self._conn.execute(ddl)

    @classmethod
    def open_default(cls) -> "AssetStore":
        """The store for this installation: index in the kernel store, files in ``asset_dir()``."""
        from redops.config import get_settings
        from redops.persistence import KERNEL, MEMORY, store_path
        path = store_path(get_settings(), KERNEL)
        if path != MEMORY:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(path, isolation_level=None, timeout=30, check_same_thread=False)
        return cls(conn, asset_dir())

    def close(self) -> None:
        self._conn.close()

    # ── paths ────────────────────────────────────────────────────────────────

    def engagement_dir(self, engagement_id: str) -> Path:
        return self._root / _engagement_dirname(engagement_id)

    def _blob_path(self, engagement_id: str, sha: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise ValueError("not a sha256 hex digest")
        return self.engagement_dir(engagement_id) / sha[:2] / sha

    @staticmethod
    def _mkdir_private(path: Path) -> None:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(path, 0o700)

    def _write_blob(self, engagement_id: str, sha: str, data: bytes) -> None:
        dest = self._blob_path(engagement_id, sha)
        if dest.exists():
            return
        self._mkdir_private(self._root)
        self._mkdir_private(self.engagement_dir(engagement_id))
        self._mkdir_private(dest.parent)
        fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=".tmp-")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.chmod(tmp, 0o600)
            os.replace(tmp, dest)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    # ── writes ───────────────────────────────────────────────────────────────

    def usage_bytes(self, engagement_id: str) -> int:
        row = self._conn.execute(
            "SELECT COALESCE(SUM(size), 0) FROM (SELECT DISTINCT stored_sha256, size FROM k_assets "
            "WHERE engagement_id=? AND stored_sha256 != '')", (engagement_id,)).fetchone()
        return int(row[0])

    def put(self, engagement_id: str, url: str, kind: str, text: str, *,
            content_type: str = "", endpoints: list[str] | None = None) -> StoredAsset:
        """Index one in-scope asset and write its masked text. Returns what happened."""
        url = clean_url(url)
        original = text.encode("utf-8", "replace")
        original_sha = _sha256(original)
        now = _now()
        rows = self._conn.execute(
            "SELECT original_sha256, version, stored_sha256, size, secrets_masked FROM k_assets "
            "WHERE engagement_id=? AND url=? AND third_party=0", (engagement_id, url)).fetchall()
        for sha, version, stored, size, n_masked in rows:
            if sha == original_sha:
                self._conn.execute(
                    "UPDATE k_assets SET last_seen=? WHERE engagement_id=? AND url=? AND original_sha256=?",
                    (now, engagement_id, url, original_sha))
                return StoredAsset(url, kind, "unchanged", version, original_sha, stored, size, n_masked)
        version = max((r[1] for r in rows), default=0) + 1
        masked = mask_secrets(text)
        data = masked.text.encode("utf-8", "replace")[:MAX_FILE_BYTES]
        stored_sha = _sha256(data)
        already = self._conn.execute(
            "SELECT 1 FROM k_assets WHERE engagement_id=? AND stored_sha256=? LIMIT 1",
            (engagement_id, stored_sha)).fetchone()
        if already or self.usage_bytes(engagement_id) + len(data) <= self._max_bytes:
            self._write_blob(engagement_id, stored_sha, data)
        else:
            stored_sha = ""
        self._conn.execute(
            "INSERT INTO k_assets (engagement_id, url, host, kind, content_type, original_sha256, "
            "stored_sha256, size, version, third_party, has_integrity, secrets_masked, endpoints, "
            "first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?,0,0,?,?,?,?)",
            (engagement_id, url, (urlsplit(url).hostname or "").lower(), kind, content_type[:200],
             original_sha, stored_sha, len(data) if stored_sha else 0, version, len(masked.hits),
             json.dumps((endpoints or [])[:500]), now, now))
        status = ("new" if version == 1 else "changed") if stored_sha else "not_stored"
        return StoredAsset(url, kind, status, version, original_sha, stored_sha,
                           len(data) if stored_sha else 0, len(masked.hits))

    def add_third_party(self, engagement_id: str, url: str, kind: str, has_integrity: bool) -> None:
        """Index a third-party file an in-scope page loads. Its body is never stored."""
        url = clean_url(url)
        now = _now()
        self._conn.execute(
            "INSERT INTO k_assets (engagement_id, url, host, kind, third_party, has_integrity, "
            "first_seen, last_seen) VALUES (?,?,?,?,1,?,?,?) "
            "ON CONFLICT(engagement_id, url, original_sha256) DO UPDATE SET last_seen=excluded.last_seen, "
            "has_integrity=excluded.has_integrity",
            (engagement_id, url, (urlsplit(url).hostname or "").lower(), kind, int(has_integrity), now, now))

    # ── reads ────────────────────────────────────────────────────────────────

    def assets(self, engagement_id: str) -> list[dict]:
        cur = self._conn.execute(
            "SELECT url, host, kind, content_type, original_sha256, stored_sha256, size, version, "
            "third_party, has_integrity, secrets_masked, endpoints, first_seen, last_seen "
            "FROM k_assets WHERE engagement_id=? ORDER BY url, version", (engagement_id,))
        cols = [d[0] for d in cur.description]
        out = []
        for row in cur.fetchall():
            item = dict(zip(cols, row))
            item["third_party"] = bool(item["third_party"])
            item["has_integrity"] = bool(item["has_integrity"])
            item["endpoints"] = json.loads(item["endpoints"] or "[]")
            out.append(item)
        return out

    def read(self, engagement_id: str, stored_sha256: str) -> str:
        """The masked text of a stored file (as text only; never executed)."""
        return self._blob_path(engagement_id, stored_sha256).read_bytes().decode("utf-8", "replace")

    def delete_engagement(self, engagement_id: str) -> int:
        """Remove every indexed asset and stored file of one engagement. Returns rows removed."""
        n = self._conn.execute("DELETE FROM k_assets WHERE engagement_id=?", (engagement_id,)).rowcount
        target = self.engagement_dir(engagement_id)
        if target.is_dir() and self._root.resolve() in target.resolve().parents:
            shutil.rmtree(target)
        return int(n or 0)
