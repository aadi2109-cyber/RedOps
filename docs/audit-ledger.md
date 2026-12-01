# Audit ledger: integrity and failure behaviour

The ledger (`redops/kernel/ledger.py`) is the append-only JSONL audit trail.
`ExecutionEngine` writes to it for every task; the state machine and agent loop
write phase and investigation events to the same file.

## Record format

```json
{"schema": 1, "seq": 17, "prev_hash": "<hash of seq 16>", "event": "tool_operation",
 "timestamp": "...", "operation_id": "...", "...fields...": "...", "hash": "<sha256>"}
```

Required on every record: `schema`, `seq`, `prev_hash`, `hash`, `event`,
`timestamp`, `operation_id` (empty when not tied to an operation). Fields are
free-form per event. Events the engine writes: `operation_started` (before the
tool runs), `tool_operation` (after, with status, outcome and counts),
`evidence_linked`, `policy_blocked`, `gate_decision`, `http_request_rejected`,
`worker_orphaned`, `audit_gap`, `audit_chain_started`.

## Integrity

* `seq` starts at 1 and increments by exactly 1: deleted, duplicated or reordered
  records are detected.
* `hash` is SHA-256 over the whole record including `prev_hash`; each record
  commits to the one before it, so editing or removing one breaks every link after.
* `<ledger>.head` stores the latest `seq`/`hash` so deleting the **tail** or the
  whole file is detected.
* This is tamper-**evident**, not tamper-proof: someone who can rewrite both
  files consistently can forge a log. Copy the head hash somewhere else (a ticket,
  a signed report) if you need to rule that out.
* Writers take an OS file lock and re-read the tail, so several ledger instances
  or processes can share one file without forking the chain (POSIX; elsewhere the
  in-process lock only).
* Files from before this format are accepted: their lines are "legacy",
  pinned by an `audit_chain_started` record that stores their SHA-256, but they
  are not individually verified.

Verify with:

```
python -m redops.main verify-ledger [path]     # exit code 1 on any problem
```

or `Ledger.verify()` / `verify_ledger(path)`. Detected: `hash_mismatch`,
`chain_broken`, `sequence_gap`, `sequence_repeat`, `unchained_record`,
`unparseable`, `unterminated_last_line`, `truncated`, `head_mismatch`,
`ledger_missing`, `legacy_changed`. The runtime verifies at the end of every
engagement and puts the result in the summary and report.

## Redaction

`redops/kernel/redaction.py` is applied to every record inside `Ledger.emit`
(defence in depth: callers also redact). It works at any depth through dicts and
lists, replaces values under sensitive keys (`token`, `password`, `secret`,
`authorization`, `cookie`, `api_key`, ...) and scrubs strings for URL userinfo,
`token=`/`api_key=`-style query parameters, `Bearer`/`Basic` credentials and
`Authorization:`/`Cookie:` header lines. Matching is by substring, so it errs on
the side of over-redacting (e.g. `max_tokens`).

## Failure behaviour (explicit policy)

If a write fails, the record is kept in a bounded in-memory buffer (10,000),
`emit` raises `AuditUnavailable`, and `Ledger.health()` reports `degraded`. The
buffer is written, in order, as soon as the file is writable again. If the buffer
overflows, newer records are dropped, the drop count is surfaced, and an
`audit_gap` record is written on recovery. Nothing is ever reported as audited
when it was not.

`ExecutionEngine` policy, with a ledger configured:

| Task | Ledger unavailable |
| --- | --- |
| Privileged: capability phase in `exploitation` / `post_exploitation`, or any phase the runbook gates (`audit_fail_closed_phases` to change the defaults) | **Does not run.** Result status `audit_blocked`, `POLICY_BLOCKED` event with code `audit_blocked`. The start record must be durably written first. |
| Everything else | Runs. Audit is `degraded`; records are buffered. |

With no ledger at all, audit is `disabled` and nothing is enforced (tests,
embedding). Operator approvals written through the state machine call
`Ledger.emit` directly, so a ledger failure there raises `AuditUnavailable` to the
caller instead of recording an approval that was never logged.

## Where degraded audit shows up

* `ExecutionEngine.audit_health()` / `audit_degraded()`.
* `AUDIT_DEGRADED` / `AUDIT_RECOVERED` events (on state change only) and an
  `audit_degraded` flag on `TASK_COMPLETED` / `TASK_FAILED` payloads.
* The run summary (`summary["audit"]`), CLI `WARN AUDIT DEGRADED` /
  `AUDIT LEDGER FAILED VERIFICATION`, and the TUI notification.
* Reports: JSON `audit` + `summary.audit_ok`; Markdown "Audit" section with an
  explicit "do not treat this engagement as fully audited" warning.
