# RedOps MVP Hardening — Implementation Spec

## Baseline
Prepared from the uploaded `RedOps-main.zip` snapshot (archive commit: `54dff029d4166c9e35173de3e2fd3c680509f701`, dated 2026-11-27). This is a ZIP snapshot, not a live-repository inspection. Re-check the current branch before implementation.

## Goal
Harden the existing RedOps architecture without a rewrite. Preserve the single Policy Enforcement Point described by ADR-0001. Make scope decisions enforceable at the actual network boundary, make execution outcomes truthful, make audit/evidence data dependable, and make builds/tests reproducible.

## Working rules
- Agents must read `GLOSSARY.md` and relevant ADRs before changing domain concepts.
- Keep changes small and independently reviewable.
- Do not add new scanning or exploitation capabilities as part of this effort.
- Network/security tests must use mocked transports or explicitly authorized local fixtures only.
- Never use the bundled database or scan export as test fixtures; replace with synthetic data.
- Do not weaken policy checks to make tests pass.
- Any architectural deviation from ADR-0001 must be raised for human review.

## Agent lanes
- **Security Agent:** scope-aware HTTP transport, effective port enforcement, adapter network-boundary migration.
- **Execution Agent:** cancellation/supervision and truthful task lifecycle.
- **Adapter Quality Agent:** normalized adapter outcomes and error reporting.
- **Data & Audit Agent:** evidence/replay/ledger integration and persistence strategy.
- **LLM & Budget Agent:** cost enforcement and agent constraints.
- **QA Agent:** regression, integration, and end-to-end test coverage.
- **Release Engineering Agent:** packaging, dependency reproducibility, CI, and artifact hygiene.
- **Integration Lead:** cross-lane integration, API contracts, ADR consistency, final acceptance.

## Definition of done
1. Every outbound HTTP request and redirect is checked against engagement scope at send time.
2. Effective destination ports are validated, including adapter defaults.
3. Cancellation/timeout semantics stop or safely contain actual work.
4. Adapter results distinguish success-with-no-findings, partial, failed, timeout, and cancelled.
5. LLM cost limits are enforced before subsequent paid calls.
6. Findings/evidence/audit records are traceable to operations and engagements.
7. Unit, integration, and local-fixture E2E tests pass in a clean environment.
8. Release artifacts exclude runtime databases, customer-like scope data, and scan exports.
9. Clean install and test-container builds are reproducible.
