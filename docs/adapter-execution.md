# Adapter execution, timeouts and cancellation

Every adapter run is supervised by `ExecutionEngine` (`redops/core/supervision.py`).
A timeout or cancellation stops the *work*, not just the wait for it.

## Task states

`queued` → `running` → one of `completed`, `failed`, `timed_out`, `cancelled`.
`cancelling` is the in-between state after a timeout or cancel request, until
the adapter's worker has actually returned. `ExecutionEngine.task_state(id)` /
`task_states()` expose them.

| Result status | Final state | Meaning |
| --- | --- | --- |
| `success`, `zero_results` | `completed` | worker returned normally |
| `timeout` | `timed_out` | adapter exceeded `timeout_seconds` and was stopped |
| `cancelled` | `cancelled` | `cancel_task`, `cancel_all`, `shutdown` or Ctrl-C |
| anything else | `failed` | policy block, tool/parse error, … |

## How stopping works

Each run gets one `CancelToken` carrying the adapter's `timeout_seconds` as a
deadline. The engine sets it on timeout, user cancellation or shutdown; the
adapter observes it:

| Adapter type | What stops the work | Resource limits |
| --- | --- | --- |
| **Subprocess** (`rustscan`, `naabu`, `httpx`, `ffuf`, `gobuster`, `gau`, `katana`, `nuclei`, `sqlmap`, `amass`, `subfinder`, `dnsx`) — use `self.run_command(...)` | The process group is sent SIGTERM, then SIGKILL after a 5 s grace, and reaped before the call returns. Children are included. Output goes to temp files, so a chatty tool cannot block on a full pipe. | `timeout_seconds` (rustscan/naabu 300, sqlmap 600, httpx 180, nuclei 300, ffuf/gobuster/amass 180, gau/katana 120, subfinder 90, dnsx 60). The deadline is shared across multiple commands in one run (e.g. ffuf per port). |
| **Native HTTP** (`form_crawler`, `owasp_checker`) — use `self.http()` | `ScopedHttpClient` checks the token before every request, redirect hop and 8 KiB body chunk. | Per-request connect/read timeout (5–8 s), 60 s total per request including redirects, bounded body size, `timeout_seconds` per run (60 / 120). |
| **Other native Python** (`nvd_cve`) | Cooperative: call `self.check_cancelled()` inside loops. | `timeout_seconds` (60). Its direct `urllib` calls have a 10 s socket timeout. |

Never use `subprocess.run` for engagement tools: it cannot be interrupted.
Adapters that catch broad exceptions must let `AdapterCancelled` and
`AdapterTimeout` through.

## Guarantees

- After a timeout or cancel, the engine waits up to `stop_grace` (default 10 s)
  for the worker to return. Only then is the result reported as stopped.
  `adapter.cleanup()` runs after that, never while the worker may still use its
  files.
- No findings, parsing or ledger "success" happen for a cancelled run; results
  of a worker that returns after cancellation are discarded.
- A worker that ignores the token is reported with `worker_stopped=False`, the
  task stays `cancelling`, it appears in `orphaned_task_ids()`, and the ledger
  records `worker_orphaned`. Its cleanup and final state happen when it returns.
- `cancel_task` / `cancel_all` are idempotent and thread-safe. `shutdown()` is
  idempotent, cancels everything running and refuses new tasks. Cancelling the
  awaiting asyncio task (Ctrl-C) stops the worker before the cancellation
  propagates.
- `cancelled` results are never retried.
