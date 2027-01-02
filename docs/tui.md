# Operator TUI (OpenTUI)

`redops tui` (or `python -m redops.tui`) opens the operator TUI. The screens are written in
TypeScript on [OpenTUI](https://opentui.com) and run on Bun; everything that decides or
records something stays in the Python runtime.

```
OpenTUI front end (redops/tui/opentui, Bun)  <-- JSON lines on stdin/stdout -->  redops/tui/bridge.py (Python)
                                                                                    |  run_engagement, build_preflight,
                                                                                    |  EngagementState, GateQueue, verdict,
                                                                                    |  ledger verification
```

## Requirements

* Bun >= 1.3.14 on `PATH`.
* One-time: `cd redops/tui/opentui && bun install --frozen-lockfile`.

`redops tui` says which of these is missing instead of starting a broken screen. It runs from
your current directory, so relative scope files and data paths behave as they do for `redops start`.

## Pages (keys 1-5)

| Key | Page | What it shows |
|---|---|---|
| 1 | **Cockpit** | tiles (tasks, kill chain progress, findings, audit), kill chain pipeline per phase, pending gates with `y` approve / `n` decline, steer box (`ctrl+s`), findings by priority, investigations and operator log, `c` cancels the run |
| 2 | **Stream** | scope file, phase queue, live colour-tagged event stream (`SCOPE:PASS/DENY`, `EXEC`, `TASK`, `GATE:*`, `AUDIT`, `STEER`...), `p` pauses, `ctrl+s` steers |
| 3 | **Scope** | engagements table (`enter` opens one), new-engagement form (`n`), parsed scope file preview (`v`), `p` builds the plan |
| 4 | **Audit** | ledger verification result, audit writer health, approval records |
| 5 | **Findings** | issues to work on (reported first, passive candidates labelled `UNCONFIRMED`) or attack-surface facts (`tab` switches), the selected finding's location, provenance, how to look again and evidence, and what was not covered; `e` writes `report.md`, `findings.json` and `summary.json` (see `docs/handoff-report.md`), `r` refreshes |

The Cockpit also handles two things while a run is going: `b` changes the context size (see `docs/context-management.md`),
and when the model proposes a workflow (`workflow_proposals_enabled`), the proposal appears with its hash and `p` installs
it or `x` rejects it. The run keeps going either way; the decision applies to the file shown, is audited, and the model
is told the outcome (`docs/workflows.md`, "Proposals"). `redops start` asks the same question on the terminal.

The **new-engagement form** (Scope page, `n`) has, besides target, scope file and context size, these optional fields:
**No-LLM mode** (empty = the model is called as usual; type `yes` to call no model for this run — the same switch as
`redops start --no-llm`, see `docs/no-llm-mode.md`: objectives come from the runbook templates, `--goal`/the Goal field
is ignored, and the planner takes its deterministic path), **Workflow file** (a path, run at the start of the
engagement), **Workflow options** (`NAME=VALUE` pairs separated by spaces, for options that file declares),
**Knowledge packs** (names, comma-separated), **Adapter pins** and **Session cookie**. The form lists the installed
workflows and packs. A bad file, option, pack name or no-LLM value is refused with the reason before a plan is built,
and the plan modal shows them, with the digest covering them (the no-LLM switch included: confirming a plan with the
model on never confirms a run with it off), so `y` confirms exactly what will run. The Cockpit header shows `LLM: OFF`
for a run started this way.

Starting a run always goes through the **plan modal**: the preflight plan (scope, hosts and ports,
phases, active/passive, gates, LLM budget, audit policy, digest) is shown before anything is sent.
`y` confirms exactly that plan, `esc` cancels and nothing runs. If the target is out of scope the
modal cannot be confirmed.

The design reference also sketched Surface, Paths and Runbooks sections. They have no data behind
them yet and are not built.

## What stays in Python (unchanged from the CLI)

* The plan and its sha256 digest (`preflight.py`). The bridge only starts a run for a digest it issued, only once, and
  an active plan needs `confirmed: true`. `run_engagement` recomputes the plan and refuses a stale confirmation.
* Scope: an out-of-scope target is refused by the bridge and again by the runtime.
* Gate decisions: `y`/`n` call the orchestrator's `approve_gate` / `decline_gate`, which write the `ApprovalRecord`
  and the ledger entry. The actor is `operator(tui)`.
* Verdict: `operator_view.verdict` decides `complete` or `INCOMPLETE`. The TUI shows `INCOMPLETE: <reasons>`,
  `RUN FAILED`, `AUDIT DEGRADED`, `LLM BUDGET HALTED` and `CANCEL REQUESTED` banners, labels a phase with partial,
  failed or blocked tasks `PARTIAL (n issues)` rather than `DONE`, and the footer shows `ledger: verified` only when the
  chain verifies and the writer is healthy (`ledger: DEGRADED` / `FAILED verification` otherwise).
* Steering sends the same `OperatorGuided` event as `redops guide`.

## Bridge protocol

One JSON object per line. Requests `{"id", "method", "params"}`, responses `{"id", "result"}` or `{"id", "error"}`, and
unprompted pushes `{"push": "ready" | "run_started" | "gate" | "run_finished", "data"}`. Methods: `hello`, `engagements`,
`runbooks`, `scope_preview`, `plan`, `start`, `snapshot`, `stream`, `decide`, `cancel`, `steer`, `audit`, `findings`, `export`, `shutdown`.
stdout is reserved for the protocol; anything else that prints goes to stderr, which the front end shows if the bridge dies.

A run lives in the bridge process: closing the TUI cancels it (`operator (tui closed)`). Past engagements can be browsed,
but gates, cancel and steering only work for a run started in the same session.

## Tests

* `tests/test_tui_bridge.py`, `tests/test_tui_bridge_e2e.py`, `tests/test_tui_launcher.py`, `tests/test_tui_state.py`
  (pytest; the e2e one drives the real runtime through the bridge against the offline fixture site).
* `cd redops/tui/opentui && bun test` (view model, headless render of every page with OpenTUI's test renderer, plan modal
  and key handling against a fake bridge). `REDOPS_PYTHON=$(which python3) bun test` also runs the TypeScript client
  against the real Python bridge (`redops` must be importable: install the package, or set `PYTHONPATH` to the repo root). `bunx tsc --noEmit` type-checks.
