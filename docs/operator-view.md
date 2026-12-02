# Operator view: plan, approval, status

## Preflight
`redops plan --target T --scope scope.json [--runbook R] [--json]` builds the plan without sending traffic: authorized scope, effective hosts and ports per capability, passive/active behavior, approval gates, LLM budget and audit-ledger policy. The plan has a sha256 digest.

`redops start` shows the plan first. If any phase is active, it requires confirmation bound to that digest: `--yes`, an interactive prompt on a terminal, otherwise it refuses (exit 1). The TUI shows the same plan in a modal; it cannot be confirmed if the target is out of scope. The run records an `engagement_preflight` ledger entry with the digest and who confirmed.

## Approvals
Gate decisions are `ApprovalRecord`s (engagement, phase, decision, actor, time, waiting task ids and capabilities) kept by `GateKeeper` and written to the audit ledger. The engine also ledgers a `gate_decision` per task.

## Questions mid-run
Some work needs a decision other than a gate. When the traffic analyzer's capture is silent (no capture configured, no request for the target within the silence threshold, or the source unreadable), the engine asks through `OperatorInputBroker` (`core/operator_input.py`): wait, import a HAR file, skip, or abort. Only that task waits, until the operator answers or the engagement is aborted; the CLI prompts, the TUI shows it on the Cockpit and `EngagementState` lists it as `AWAITING OPERATOR`. Questions and answers are ledgered (`operator_question`, `operator_answer`). See `docs/traffic-analyzer.md`.

## Status
`operator_view.classify` maps task statuses to labels: success, success with zero findings, PARTIAL coverage, FAILED, TIMED OUT, CANCELLED, blocked variants, SKIPPED by operator. `EngagementState` folds events (tasks, gates, budget, audit health, cancellation). `verdict` never reports a run with partial, failed, cancelled, blocked or degraded parts as complete; the CLI prints `INCOMPLETE` with reasons. The TUI (see `docs/tui.md`) shows the same states on its Cockpit, Stream and Audit pages, with a `c` binding to cancel.
