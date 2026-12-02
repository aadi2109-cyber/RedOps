# Plan: HTTP traffic (web proxy) analyzer

Status: phase 1 implemented in this PR. Design and safety notes: `docs/traffic-analyzer.md`.

## Problem
RedOps could scan and probe targets but could not analyze HTTP requests/responses captured by an intercepting proxy, so manual testing and proxy history never became findings.

## Decision: read from Caido, don't build a proxy
Caido (`caido-cli`) already captures traffic and exposes it over GraphQL, so RedOps reads captures instead of reimplementing interception, TLS handling and storage. A HAR import keeps the analyzer usable with any other proxy and offline.

## Phases
1. **Passive analysis (this PR).** `Exchange` model, 8 check groups, HAR + Caido sources, `http_traffic_analysis` capability and `traffic_analyzer` adapter, tests.
2. **Runbook wiring (needs a decision).** Add the capability to `web-surface` / `api-audit` chains and let the operator view show "capture needed". Open question: what should the run do when no capture is configured, skip silently or ask the operator?
3. **Caido lifecycle.** Optional helper to start `caido-cli` on a local port, create a scope from the engagement scope, and print the proxy address for the operator.
4. **Richer analysis.** Parameter/endpoint inventory feeding `web_param_discovery`; auth-flow and JWT checks; cache-control on sensitive responses; mixed content; per-endpoint diffing across roles for access-control hints.
5. **Active follow-ups.** Replay selected captured requests with mutations through `ScopedHttpClient` (scope-checked), behind the exploitation gate.

## Risks
- Caido's GraphQL API is documented as public but "stability is not guaranteed"; the query is isolated in `traffic_sources.py` and tested against a fake server built from the published schema.
- Caido tokens come from its own OAuth/PAT flow; RedOps only consumes an access token.
- Captures can contain real credentials; analysis never copies them into findings, but the capture files themselves are the operator's to protect (`captures/` should be gitignored).
