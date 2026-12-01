# Adapter results and retry policy

Every adapter run ends in one `AdapterOutcome` (`redops/adapters/results.py`).
`TaskResult.result` carries the typed `AdapterResult`; `TaskResult.status` keeps
the string the rest of the code already uses.

| Outcome | `TaskResult.status` | Meaning |
| --- | --- | --- |
| `success` | `success` / `zero_results` | Every operation completed. **Zero findings is still success**: the scan ran and found nothing. |
| `partial` | `partial` | Some operations completed, some failed. Findings from the completed part are kept; coverage is incomplete. |
| `failed` | `tool_error` / `parse_error` | Nothing useful completed, or the tool itself failed. |
| `timed_out` | `timeout` | Stopped because the time budget ran out (ticket 03). |
| `cancelled` | `cancelled` | Stopped on request (ticket 03). |

Blocks that never reached an adapter (`scope_blocked`, `opsec_blocked`,
`gate_blocked`, `capability_unavailable`, ...) have no `AdapterResult`.

`AdapterResult` also carries `attempted` / `completed` / `failed` / `skipped`
counts, `warnings`, structured `errors` (`kind`, `message`, redacted `target`,
`retryable`), the ledger `operation_id` and the `finding_ids` it produced.

## How adapters report

Adapters record what they did in `self.report` (an `OperationReport`) instead of
swallowing errors:

* `self.run_command(...)` records a clean exit as completed, a non-zero exit as a
  `tool_exit` failure, and a missing binary as `tool_missing`.
* `self.http_request(...)` records a response (any status code) as completed, a
  network error as `network` failure, and a scope refusal as *skipped* (`policy`).
* A parser that finds unusable output calls
  `self.report.mark_output_unusable(ErrorKind.PARSE, ...)`, so a tool that exited 0
  with garbage is never reported as a clean zero-finding scan.

Only **expected** failures are caught (`OSError`, HTTP protocol errors, policy
rejections). Anything else is a bug: `ExecutionEngine` reports it as `failed`
with an `internal` error (logged with a traceback), never as an empty success.

Outcome rules (`classify_outcome`): no failures → success; failures but something
completed or a finding exists → partial; failures and nothing completed → failed.
Policy skips alone don't make a run partial, but a run where everything was
skipped is `failed`.

## Retry policy

`ErrorKind` decides, in one table:

| Kind | Retryable |
| --- | --- |
| `network`, `tool_exit` | yes |
| `tool_missing`, `parse`, `policy`, `timeout`, `cancelled`, `internal` | **no** |

A run is retried (once) only if its outcome is `failed` and **every** recorded
error is retryable. Policy failures are never retried, a single non-transient
error in the mix prevents a retry, and `partial` runs are not retried (it would
duplicate findings).

## Where coverage shows up

* `ExecutionEngine.coverage(engagement_id)` / `incomplete_coverage(...)`: one
  record per run.
* `TASK_COMPLETED` / `TASK_FAILED` event payloads: `outcome`, `complete`,
  `attempted`, `failed`.
* Reports: JSON `coverage` + `summary.coverage_complete`; Markdown "Coverage"
  section with an explicit "Coverage is incomplete" warning.
* CLI (`WARN Incomplete coverage: ...`) and TUI notification after a run.
* `partial` satisfies prerequisites (its findings are usable) but is not
  recorded as a completed phase, and planning context lists it as `PARTIAL`.

## Migration status

All executing adapters are migrated (`rustscan`, `nmap`, `ffuf`, `nuclei`, `sqlmap`, `amass`,
`subfinder`, `dnsx`, `form_crawler`, `owasp_checker`, `nvd_cve`). Adapters that
record nothing are treated as legacy: no recorded failures means `success`, as
before. `recon/ffuf_stub.py` is a non-executing placeholder.
