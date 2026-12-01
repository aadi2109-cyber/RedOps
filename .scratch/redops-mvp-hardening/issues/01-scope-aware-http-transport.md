# 01 — Implement one scope-aware HTTP transport

Status: claimed
Agent: Security Agent
Priority: P0
Type: task
Blocked by: none

## Context
`redops/core/scope_gate.py` validates a supplied target, while HTTP-capable adapters such as `redops/adapters/scanning/form_crawler.py` and `redops/adapters/scanning/owasp_checker.py` can consume URL collections from task options. The policy check on the task target does not prove that each later request remains in scope.

ADR-0001 establishes a single policy enforcement point. The transport must complement that decision at the network boundary, not create a parallel authorization system.

## Work
- Design a shared HTTP transport/client under `redops/core/` that requires an engagement-scoped authorization context.
- Validate each requested URL immediately before sending it: scheme, normalized hostname, effective port, and scope membership.
- Resolve hostnames and reject destinations that violate configured scope/denied-network rules.
- Disable automatic redirect following; handle redirects explicitly and revalidate every `Location` before following.
- Fail closed when validation or DNS resolution is ambiguous.
- Emit structured allow/reject audit events without leaking credentials or sensitive query values.
- Migrate the existing HTTP adapters to this transport; avoid direct `requests`/`httpx`/`urllib` calls outside the shared boundary for engagement traffic.

## Acceptance criteria
- Cross-domain links and out-of-scope URL options are rejected before a request is sent.
- Redirects to an out-of-scope host, disallowed port, loopback, or private address are rejected.
- In-scope requests continue to work against a local test HTTP fixture.
- URL parsing edge cases (userinfo, encoded host forms, IPv6 literals, malformed ports) fail safely.
- Tests prove no network call occurs on rejected destinations.
- A code search and test guard identify any remaining direct HTTP request paths in adapters.

## Likely files
`redops/core/scope_gate.py`, new `redops/core/scope_aware_http.py`, `redops/adapters/scanning/form_crawler.py`, `redops/adapters/scanning/owasp_checker.py`, plus tests.

## Dependencies
Coordinate interface with Ticket 02. This is a defensive authorization boundary; test only with mocks and local fixtures.


## Comments
- 2026-12-01: Implemented in `redops/core/scope_aware_http.py` (`ScopedHttpClient`). ExecutionEngine attaches one per task to adapters that set `uses_http_client`; `form_crawler` and `owasp_checker` migrated. Per-request decisions are published after the adapter returns (`SCOPE_REJECTED` / new `HTTP_REQUEST_AUTHORIZED`) and rejections go to the ledger, with userinfo and query values redacted. The connection is pinned to the validated IP (no DNS rebinding). `nvd_cve` still uses urllib directly: it only calls the public NVD API, and `tests/test_scope_aware_http.py` allow-lists it explicitly. Ticket 03 note: `ScopedHttpClient` has per-request timeouts but no cancellation hook yet. Left open for review.
