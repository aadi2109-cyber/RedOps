# Rebuild the operator TUI on OpenTUI

Status: implemented (see docs/tui.md)

Move the TUI from Textual to OpenTUI, using the "RedOps Operator Cockpit / Live Run & Log Stream / Scope & Engagements"
designs as the reference, without weakening the hardening work: operator approval, plan confirmation bound to the
digest, audit ledger, and INCOMPLETE / degraded indicators.

## Decisions
- Front end is TypeScript on Bun (`redops/tui/opentui`); the runtime stays Python. They talk over JSON lines through
  `redops/tui/bridge.py`, which reuses `run_engagement`, `build_preflight`, `EngagementState`, `GateQueue`, `verdict`.
- Pages: Cockpit, Stream, Scope & Engagements, Audit, plus the plan modal. Surface, Paths and Runbooks from the design
  are not built (no data behind them).
- Textual app, its smoke test and the `textual` dependency are removed; `tui/state.py` (no UI code) is kept.
- Tests: pytest for the bridge (including the real runtime against the offline fixture), `bun test` for view model and
  headless page rendering, a CI job for both.

## Guesses
- Page keys are 1 Cockpit, 2 Stream, 3 Scope, 4 Audit (the design numbered seven sections).
- "agent: Claude Opus 4.6" and "RedOps v2.4" in the design are not shown; the version and ledger status come from the runtime.
- The design's inject/steer box is wired to the existing `OperatorGuided` event (same as `redops guide`).
