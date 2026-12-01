"""
Ledger — append-only, tamper-evident JSONL audit trail for all kernel operations.

Each line is one record::

    {"schema": 1, "seq": 17, "prev_hash": "<hash of record 16>", "event": ...,
     "timestamp": ..., "operation_id": ..., <fields>, "hash": "<sha256>"}

* ``seq`` starts at 1 and increases by exactly 1, so a deleted, duplicated or
  reordered record is detectable.
* ``hash`` = SHA-256 over the record (including ``prev_hash``), and ``prev_hash``
  is the previous record's ``hash``: editing or removing a record breaks every
  link after it. A ``<ledger>.head`` sidecar remembers the latest seq/hash so
  *truncating the tail* is detected too. This is tamper-*evident*, not
  tamper-proof: someone who can rewrite both files consistently can forge a log.
  Ship the head hash somewhere else if that matters.
* Secrets are redacted recursively before anything is written (``redaction.py``).
* Writes take an OS file lock and re-read the tail, so several processes or
  ledger instances can share one file without forking the chain.

Failure behaviour is explicit. If a write fails the record is kept in a bounded
in-memory buffer, ``emit`` raises ``AuditUnavailable`` and the ledger reports
``degraded`` through ``health()`` and the health listener. Buffered records are
written, in order, as soon as the file is writable again. The caller decides
whether to stop (see ExecutionEngine's fail-closed audit policy); the ledger
never pretends a failed write succeeded.

Files written before this format existed are accepted: their lines are treated
as legacy (hash-pinned by an ``audit_chain_started`` record, not verified).
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from uuid import uuid4

import structlog

from redops.kernel.redaction import redact

try:  # POSIX advisory locking; other platforms fall back to the in-process lock
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

structlog.configure(
    processors=[
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        structlog.processors.add_log_level,
        structlog.processors.JSONRenderer(),
    ],
    wrapper_class=structlog.make_filtering_bound_logger(20),
    cache_logger_on_first_use=True,
)

SCHEMA_VERSION = 1
GENESIS_HASH = "0" * 64
MAX_BUFFERED = 10_000


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


class AuditUnavailable(OSError):
    """An audit record could not be written to the ledger (it is buffered, not lost)."""


@dataclass
class AuditHealth:
    state: str = "ok"            # "ok" | "degraded"
    failed_writes: int = 0       # write attempts that failed since start
    buffered: int = 0            # records waiting to be written
    dropped: int = 0             # records lost because the buffer overflowed
    last_error: str = ""
    degraded_since: str = ""
    last_seq: int = 0            # last durably written sequence number
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "state": self.state, "failed_writes": self.failed_writes,
            "buffered": self.buffered, "dropped": self.dropped,
            "last_error": self.last_error, "degraded_since": self.degraded_since,
            "last_seq": self.last_seq, "warnings": list(self.warnings),
        }


@dataclass
class VerifyReport:
    ok: bool
    records: int = 0
    legacy_lines: int = 0
    errors: list[dict] = field(default_factory=list)
    head_checked: bool = False

    def to_dict(self) -> dict:
        return {"ok": self.ok, "records": self.records, "legacy_lines": self.legacy_lines,
                "errors": list(self.errors), "head_checked": self.head_checked}


def _canonical(record: dict) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)


def _hash_record(record_without_hash: dict) -> str:
    return hashlib.sha256(_canonical(record_without_hash).encode("utf-8")).hexdigest()


def _head_path(path: Path) -> Path:
    return path.with_name(path.name + ".head")


class Ledger:
    """Append-only structured audit log. One JSONL line per event."""

    def __init__(self, path: str | Path, *, max_buffered: int = MAX_BUFFERED, fsync: bool = True) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._logger = structlog.get_logger("redops.ledger")
        self._fsync = fsync
        self._max_buffered = max_buffered
        self._mutex = threading.RLock()
        self._pending: list[dict] = []
        self._health = AuditHealth()
        self._listener: Callable[[AuditHealth], None] | None = None
        self._cache: tuple[int, int, str] | None = None  # (file size, seq, hash) after our last write

    # ── public API ───────────────────────────────────────────────────────────

    def emit(self, event: str, operation_id: str | None = None, **fields: Any) -> None:
        """Append an event. Raises AuditUnavailable if it could not be written
        (the record stays buffered and is retried on the next emit)."""
        payload = redact({
            **fields,
            "event": event,
            "timestamp": _utc(),
            "operation_id": operation_id or "",
        })
        with self._mutex:
            accepted = len(self._pending) < self._max_buffered
            if accepted:
                self._pending.append(payload)
            else:
                self._health.dropped += 1
            ok = self._flush()
            self._health.buffered = len(self._pending)
        if not accepted:
            raise AuditUnavailable("audit buffer is full; this record was dropped (an audit_gap will be written)")
        if not ok:
            raise AuditUnavailable(
                f"audit ledger {self.path} is unavailable: {self._health.last_error}"
            )
        self._logger.info(event, **{k: v for k, v in payload.items() if k not in ("event", "timestamp")})

    def health(self) -> AuditHealth:
        with self._mutex:
            h = self._health
            return AuditHealth(h.state, h.failed_writes, len(self._pending), h.dropped,
                               h.last_error, h.degraded_since, h.last_seq, list(h.warnings))

    def set_health_listener(self, listener: Callable[[AuditHealth], None] | None) -> None:
        """Called (synchronously, inside emit) when the state flips ok <-> degraded."""
        self._listener = listener

    def flush(self) -> bool:
        """Retry buffered records now. True if nothing is left waiting."""
        with self._mutex:
            ok = self._flush()
            self._health.buffered = len(self._pending)
            return ok

    def verify(self) -> VerifyReport:
        return verify_ledger(self.path)

    def new_operation_id(self) -> str:
        return uuid4().hex

    def emit_evidence_link(self, operation_id: str, fact_ids: list[str], tool: str = "") -> None:
        """Record which facts were produced by a given operation."""
        self.emit(
            "evidence_linked",
            operation_id=operation_id,
            fact_ids=fact_ids,
            tool=tool,
        )

    def emit_gate(self, engagement_id: str, gate_name: str, status: str, actor: str = "") -> None:
        self.emit(
            "gate_decision",
            engagement_id=engagement_id,
            gate=gate_name,
            status=status,
            actor=actor,
        )

    # ── writing ──────────────────────────────────────────────────────────────

    def _flush(self) -> bool:
        if not self._pending:
            return True
        try:
            last_seq = self._write_pending()
        except OSError as exc:
            self._mark_degraded(exc)
            return False
        self._pending.clear()
        self._mark_ok(last_seq)
        return True

    def _write_pending(self) -> int:
        with self.path.open("a+b") as fh:
            self._lock(fh)
            try:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                seq, prev = self._tail(fh, size)
                chunks: list[bytes] = []
                if size > 0 and not self._ends_with_newline(fh, size):
                    # A crash mid-write left a partial line: isolate it on its own
                    # line (verification will flag it) instead of gluing records to it.
                    chunks.append(b"\n")
                batch = list(self._pending)
                if seq == 0 and size > 0 and prev == GENESIS_HASH:
                    batch.insert(0, self._chain_start_record(fh))
                if self._health.dropped:
                    batch.append({"event": "audit_gap", "timestamp": _utc(), "operation_id": "",
                                  "dropped_records": self._health.dropped,
                                  "reason": "audit buffer overflowed while the ledger was unavailable"})
                    self._health.dropped = 0
                for payload in batch:
                    seq += 1
                    body = {"schema": SCHEMA_VERSION, "seq": seq, "prev_hash": prev, **payload}
                    prev = _hash_record(body)
                    chunks.append((_canonical({**body, "hash": prev}) + "\n").encode("utf-8"))
                fh.write(b"".join(chunks))
                fh.flush()
                if self._fsync:
                    os.fsync(fh.fileno())
                self._cache = (fh.tell(), seq, prev)
            finally:
                self._unlock(fh)
        self._write_head(seq, prev)
        return seq

    def _chain_start_record(self, fh) -> dict:
        """First chained record in a file that already holds pre-chain (legacy) lines."""
        fh.seek(0)
        content = fh.read()
        fh.seek(0, os.SEEK_END)
        return {
            "event": "audit_chain_started", "timestamp": _utc(), "operation_id": "",
            "legacy_lines": content.count(b"\n") + (0 if content.endswith(b"\n") else 1),
            "legacy_bytes": len(content),
            "legacy_sha256": hashlib.sha256(content).hexdigest(),
        }

    def _tail(self, fh, size: int) -> tuple[int, str]:
        """(seq, hash) of the last chained record in the file, from cache when valid."""
        if self._cache is not None and self._cache[0] == size:
            return self._cache[1], self._cache[2]
        if size == 0:
            return 0, GENESIS_HASH
        fh.seek(0)
        last: tuple[int, str] | None = None
        # Scan backwards by reading whole file lines; ledgers are small relative to
        # memory and this only runs when another writer changed the file.
        for raw in reversed(fh.read().splitlines()):
            try:
                rec = json.loads(raw)
            except ValueError:
                continue  # corrupt/partial line: chain from the last good record
            if isinstance(rec, dict) and isinstance(rec.get("seq"), int) and isinstance(rec.get("hash"), str):
                last = (rec["seq"], rec["hash"])
                break
        fh.seek(0, os.SEEK_END)
        return last if last else (0, GENESIS_HASH)

    @staticmethod
    def _ends_with_newline(fh, size: int) -> bool:
        fh.seek(size - 1)
        last = fh.read(1)
        fh.seek(0, os.SEEK_END)
        return last == b"\n"

    @staticmethod
    def _lock(fh) -> None:
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)

    @staticmethod
    def _unlock(fh) -> None:
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def _write_head(self, seq: int, digest: str) -> None:
        head = _head_path(self.path)
        tmp = head.with_name(head.name + ".tmp")
        try:
            tmp.write_text(json.dumps({"seq": seq, "hash": digest}), encoding="utf-8")
            os.replace(tmp, head)
        except OSError as exc:
            msg = f"could not update {head.name}: {exc}; tail truncation may go undetected"
            if msg not in self._health.warnings:
                self._health.warnings.append(msg)

    # ── health ───────────────────────────────────────────────────────────────

    def _mark_degraded(self, exc: OSError) -> None:
        h = self._health
        h.failed_writes += 1
        h.last_error = f"{type(exc).__name__}: {exc}"
        if h.state != "degraded":
            h.state = "degraded"
            h.degraded_since = _utc()
            self._notify()

    def _mark_ok(self, last_seq: int) -> None:
        h = self._health
        h.last_seq = last_seq
        if h.state != "ok":
            h.state = "ok"
            self._notify()

    def _notify(self) -> None:
        if self._listener is not None:
            snapshot = self.health()
            snapshot.buffered = len(self._pending)
            self._listener(snapshot)


def verify_ledger(path: str | Path) -> VerifyReport:
    """Check a ledger's sequence, hash chain and head. Never raises on bad content."""
    path = Path(path)
    errors: list[dict] = []

    def err(line: int, kind: str, message: str) -> None:
        errors.append({"line": line, "kind": kind, "message": message})

    head_file = _head_path(path)
    head: dict | None = None
    if head_file.exists():
        try:
            head = json.loads(head_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            err(0, "head_unreadable", f"{head_file.name} exists but cannot be read")
    if not path.exists():
        if head is not None:
            err(0, "ledger_missing", f"{path.name} is missing but {head_file.name} exists")
        return VerifyReport(ok=not errors, errors=errors, head_checked=head is not None)

    data = path.read_bytes()
    expected_seq, prev, records = 1, GENESIS_HASH, 0
    legacy_lines, chain_started = 0, False
    last_seq, last_hash = 0, GENESIS_HASH
    lines = data.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    elif lines:
        err(len(lines), "unterminated_last_line", "the last line has no newline (interrupted write?)")

    offset = 0
    for number, raw in enumerate(lines, start=1):
        line_bytes = len(raw) + 1
        try:
            rec = json.loads(raw) if raw.strip() else None
        except ValueError:
            rec = None
            err(number, "unparseable", "line is not valid JSON")
            offset += line_bytes
            continue
        if rec is None:
            offset += line_bytes
            continue
        if not isinstance(rec, dict) or "seq" not in rec:
            if chain_started:
                err(number, "unchained_record", "record without seq/hash inside the chain")
            else:
                legacy_lines += 1
            offset += line_bytes
            continue

        chain_started = True
        records += 1
        seq, rec_hash = rec.get("seq"), rec.get("hash")
        if seq != expected_seq:
            kind = "sequence_gap" if isinstance(seq, int) and seq > expected_seq else "sequence_repeat"
            err(number, kind, f"expected seq {expected_seq}, found {seq}")
        if rec.get("prev_hash") != prev:
            err(number, "chain_broken", "prev_hash does not match the previous record")
        body = {k: v for k, v in rec.items() if k != "hash"}
        if rec_hash != _hash_record(body):
            err(number, "hash_mismatch", "record content does not match its hash (edited?)")
        if rec.get("event") == "audit_chain_started":
            if rec.get("legacy_sha256") != hashlib.sha256(data[: rec.get("legacy_bytes", 0)]).hexdigest():
                err(number, "legacy_changed", "pre-chain lines were modified after the chain started")
        if isinstance(seq, int):
            expected_seq = seq + 1
            last_seq = seq
        if isinstance(rec_hash, str):
            prev = rec_hash
            last_hash = rec_hash
        offset += line_bytes

    head_checked = False
    if head is not None:
        head_checked = True
        if last_seq < head.get("seq", 0):
            err(0, "truncated", f"ledger ends at seq {last_seq} but head records seq {head.get('seq')}")
        elif last_seq == head.get("seq") and last_hash != head.get("hash"):
            err(0, "head_mismatch", "ledger tail hash differs from the head file")
    return VerifyReport(ok=not errors, records=records, legacy_lines=legacy_lines,
                        errors=errors, head_checked=head_checked)


# Backward-compat alias — existing code that imports OperatorLog from here still works
OperatorLog = Ledger
