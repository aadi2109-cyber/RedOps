# RedOps MVP Hardening — Agent Ticket Map

Baseline: uploaded ZIP commit `54dff029d4166c9e35173de3e2fd3c680509f701` (2026-11-27). Verify against current Git HEAD before implementation.

## Agent assignments

### Security Agent
- [01] Scope-aware HTTP transport — P0
- [02] Effective port enforcement — P0

### Execution Agent
- [03] Execution supervision and cancellation — P0

### Adapter Quality Agent
- [04] Standard adapter results — P1

### LLM & Budget Agent
- [05] Cost-budget enforcement — P1
- [09] Agent task contract and guardrails — P1

### Data & Audit Agent
- [06] Evidence/replay integration — P1
- [07] Persistence strategy and migrations — P1
- [08] Ledger audit integrity — P1

### QA Agent
- [11] Security and E2E regression suite — P1

### Release Engineering Agent
- [12] Packaging, CI, and artifact hygiene — P1

### Integration Lead
- [10] Operator preview and status — P2
- Cross-ticket contract review and final acceptance.

## Suggested execution order
1. Start Tickets 01, 02, and 03 in parallel, with Security and Execution agents agreeing on task/transport interfaces.
2. Start Tickets 04, 05, 06, 07, 08, and 09 once their relevant contracts are agreed; implementation can overlap where schemas are stable.
3. Start Ticket 11 immediately with test scaffolding, then extend it as fixes land.
4. Ticket 12 can proceed in parallel, coordinating exact commands with QA.
5. Ticket 10 should integrate the finalized task/result/budget/audit states.
6. Integration Lead verifies ADR-0001 consistency, runs the full suite, and signs off the Definition of Done.

## Coordination rules
- One agent owns each ticket; other agents contribute via review, not overlapping edits.
- Any shared schema change must be proposed in the ticket comments before implementation.
- Keep each PR scoped to one ticket where practical.
- Do not merge security-boundary changes without regression tests.
- Use only mocks and authorized local fixtures for network behavior.
