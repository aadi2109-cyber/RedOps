# 02 — Validate effective ports, including adapter defaults

Status: claimed
Agent: Security Agent
Priority: P0
Type: task
Blocked by: none

## Context
`ScopeGate.check()` only rejects a port when a port is present and the scope has an allow-list. Some adapters can supply/default a port after the initial task-target check. The policy decision must cover the effective destination, not merely explicitly supplied task fields.

## Work
- Trace how `PolicyEngine` derives and sanitizes `port`/`ports` from task options.
- Resolve adapter defaults before authorization, or require adapters to declare their effective destination port(s) in a validated task contract.
- Ensure omitted ports cannot bypass a non-empty `allowed_ports` policy.
- Apply the same rule to URL default ports (HTTP/HTTPS) and explicit alternate ports.
- Keep port authorization consistent between task-level policy and Ticket 01's per-request transport.

## Acceptance criteria
- A task with no explicit port is rejected if its adapter's effective port is not authorized.
- Explicit allowed ports pass; explicit disallowed ports fail.
- HTTP and HTTPS default ports are treated explicitly and consistently.
- Tests cover URL with no port, explicit port, malformed port, and adapter-specific defaults.
- Planner and CyberAgent paths produce identical policy outcomes.

## Likely files
`redops/core/scope_gate.py`, `redops/core/policy.py`, `redops/core/option_schemas.py`, adapter definitions, tests.

## Dependencies
Ticket 01 interface alignment; do not duplicate URL validation logic.


## Comments
- 2026-12-01: `Capability.default_port` declares the port adapters use when none is given; `PolicyEngine._enforce_ports` resolves it (URL target port or scheme default first), authorizes it, and writes it into `options["port"]`. Empty `ports` lists and comma strings no longer bypass or mis-parse. `ScopeGate` now uses effective ports for URLs, rejects malformed ports, handles bare IPv6 and checks CIDR targets as whole ranges. The port-scan retarget behaviour (out-of-scope request becomes the allow-list) is unchanged. Left open for review.
