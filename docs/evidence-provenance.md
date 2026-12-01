# Evidence, replay and provenance

Wired in `ExecutionEngine._run_once`; storage in `redops/kernel/{evidence,replay,provenance}.py`.

**Flow.** `operation_started` (ledger) allocates the operation id. When the adapter returns,
before `FINDING_CREATED` is published, the engine (1) redacts each finding's evidence,
(2) writes evidence, (3) stamps the finding with `operation_id`, `source_capability`,
`evidence_id`, `evidence_hash`. Every store that persists the finding (facts, lifecycle,
reports) therefore sees the redacted, stamped version. After the run it appends one
`ReplayLog` record (capability, tool, target, redacted options, status, produced finding
ids, start time) and emits `tool_operation` and `evidence_linked` (with evidence ids).

**One raw payload.** Raw tool output is stored once, per operation, as an evidence record
with `fact_id = op:<operation_id>` (capped at 64 KB, `extra.truncated` says if cut).
Per-finding records hold only the finding's structured evidence (capped at 8 KB) and
`extra.raw_ref` pointing at the operation record. Findings keep their own evidence dict
(the same structured data) because the lifecycle and reports read it.

**Integrity.** `Evidence.sha256` covers every content field. `EvidenceStore.verify` and
`verify_engagement` recompute it; `engine.timeline(engagement_id)` marks each evidence
record `verified`; `summary["provenance"]` lists failures. Legacy rows without a hash are
reported as unverified, never as good.

**Redaction.** `redops.kernel.redaction` runs on evidence on write (defense in depth),
on replay options, on findings before they persist, and again when reports are built.

**Persistence failure policy.** Evidence/replay writes happen after the tool ran, so a
failure cannot undo it. It is never silent: counted, logged, written to the ledger
(`provenance_persist_failed`), published as `AUDIT_DEGRADED` (`component: evidence`),
and `audit_health()` turns `degraded` with `provenance_failures`. Normal work continues in
that degraded mode. Privileged (audit-required) tasks refuse to start (`audit_blocked`)
while the provenance store is failing, the same rule as an unavailable ledger.

**Timeline.** `engine.timeline(eid)` returns operations in order, each with its raw-output
record and its findings and their evidence. Blocked tasks never reach an operation, so
they appear in the ledger only.
