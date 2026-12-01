# 11 — Build regression and local-fixture end-to-end test coverage

Status: open
Agent: QA Agent
Priority: P1
Type: task
Blocked by: none

## Context
The archive contains a substantial unit-test suite, but the reviewed snapshot did not demonstrate an end-to-end engagement against a local fixture. Critical URL-authority and cancellation behaviors need regression coverage.

## Work
- Add isolated local HTTP fixtures and fake adapters; no public targets.
- Add scope tests for cross-domain URLs, redirect changes, disallowed ports, IP literals, denied networks, and DNS resolution changes.
- Add tests for planner/CyberAgent policy parity.
- Add timeout/cancellation tests that prove actual work stops.
- Add adapter outcome tests for zero findings, partial failure, full failure, timeout, and cancellation.
- Add E2E test: create engagement → preview → approve → execute fixture runbook → persist finding/evidence → generate report → replay timeline.
- Ensure tests never use bundled customer-like artifacts or external network access.

## Acceptance criteria
- Security regressions from Tickets 01–03 are covered.
- E2E test runs deterministically offline.
- Test suite runs from a clean environment using documented commands.
- CI can execute all required tests.
- Test artifacts are synthetic and isolated per test.

## Likely files
`tests/` and test configuration; fixture helpers as needed.

## Dependencies
Tests should be added alongside implementation where possible; final E2E depends on Tickets 01–10.


## Comments
