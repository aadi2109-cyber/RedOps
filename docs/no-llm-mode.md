# No-LLM mode

`redops start --no-llm` (or `REDOPS_LLM_ENABLED=false`) runs an engagement without calling any model.
`redops plan --no-llm` previews it. It is for runs where no model is available, allowed or wanted, and for
repeatable runs: the same runbook and target take the same path. The operator TUI (`redops tui`) has the same
switch as a **No-LLM mode** field on the new-engagement form (Scope page, `n`; `docs/tui.md`): type `yes` there
instead of passing `--no-llm`.

## What it does

- No provider is built and none is called. `LLMRouter.route()` and `get_provider()` raise `LLMDisabled`, and
  the planner, goal breakdown and agent are given no router at all, so each takes its deterministic path.
- Objectives come from the runbook templates for the target type, not from the goal text. `--goal` text is
  ignored (the first log line says so).
- The planner runs the graph walk: it picks the next capability whose prerequisites are met, in registry order.
- A goal condition is checked by string match only.
- The preflight plan prints `LLM : OFF`, and the setting is part of the plan digest, so confirming a plan
  with the model on does not confirm a run with it off. The ledger gets an `llm_mode` event.
- Scope, policy, opsec, approval gates, the audit ledger and evidence provenance are unchanged.
  Gates are still declined when no terminal is attached.

## How objectives end

An objective closes only when none of its capabilities can run any more, not as soon as one success
criterion holds. Each capability that never ran is listed with the reason (`no installed tool provides it`,
`waiting on web_param_discovery`, `not valid for a ip target`, `phase ... is not in the runbook`).

- Every capability ran: the objective is `COMPLETE`.
- Some did not: it is `COMPLETE`, the run ends `partial` and the verdict is `INCOMPLETE` with a `not run:` reason.
- None could run: the objective is `FAILED` (listed in `failed_objectives`), the run moves on to the next
  objective and ends `failed`.

The same lists appear in `report.md` under **Not covered** (see `docs/handoff-report.md`).

## What you lose

- Free-text goals do not shape the run. Use a runbook that matches the work.
- Tool options come from findings and the runbook, not from a model's suggestions.
- Nothing decides which of several equally valid next steps is the most useful one.

## Tests

`tests/test_no_llm_mode.py` fails if the router, a provider or the scripted model is reached in this mode,
and checks that `web-surface` runs all three objectives and names `vuln_scan` and `cve_correlation` as not run.
