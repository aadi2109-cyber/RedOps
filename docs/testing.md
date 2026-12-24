# Testing

Run everything offline from a clean checkout:

```bash
pip install -c constraints.txt -e ".[dev]"
python -m pytest tests -q
```

No test needs external network access, external tools (`nmap`, `ffuf`, ...), an LLM, or any bundled customer-like data. Each test builds its own synthetic databases, ledgers and scope files in a temporary directory. `tests/test_repo_hygiene.py` and `tests/test_release_archive.py` fail if real data artifacts are tracked or shipped.

## Where the security regressions live

| Risk | Tests |
|---|---|
| Every HTTP request and redirect is scope-checked at send time (cross-domain URLs, redirects, ports, IP literals, denied networks, DNS answers, address pinning) | `test_scope_aware_http.py`, `test_port_scope.py`, `test_effective_ports.py` |
| One task contract for planner and CyberAgent; LLM cannot set scope/approval/policy | `test_task_contract.py`, `test_policy_enforcement.py`, `test_injection_containment.py` |
| Timeouts and cancellation stop real work (process trees, workers, downloads) | `test_execution_supervision.py` |
| Success, zero findings, partial, failed, timed out, cancelled | `test_adapter_results.py`, `test_operator_view.py` |
| Budget, evidence/replay provenance, persistence, audit ledger | `test_budget.py`, `test_evidence_provenance.py`, `test_persistence.py`, `test_ledger*.py` |
| Operator preview, confirmation, approvals, status | `test_operator_view.py` |
| Whole engagement: preview, confirm, approve, run, evidence, report, replay | `test_e2e_fixture.py` |
| No-LLM mode: no model is reached, every objective runs, what did not run is named, goal check falls back | `test_no_llm_mode.py` |
| Handoff package: grouping, evidence, not-covered list, the CLI rebuilds what the run wrote, ids cannot leave the folder | `test_handoff_report.py`, `test_tui_bridge.py` (`TestFindingsAndExport`) |
| Passive traffic analysis: HAR/Caido sources, capture-dir confinement, target-only findings, no secrets or tokens in output | `test_traffic_analyzer.py` |
| Continuous traffic analysis: endpoint model, identities, IDOR / access-control / SSRF candidates, Caido cursor, no double reporting, no values or credentials stored | `test_traffic_access.py` |
| Client asset store and analysis: masking at rest, versions and caps, third-party index without bodies, client-side checks, no secrets in findings or on disk | `test_asset_store.py` |

## The end-to-end fixture

`tests/fixture_support.py` provides a synthetic web app on an ephemeral `127.0.0.1` port that records every request, two fake binary-tool adapters (`port_scan`, `web_path_discovery`) that still make real scope-checked requests, and a scripted LLM. The real runtime, planner, CyberAgent, policy engine, scope-aware client, `form_crawler`, `owasp_checker`, evidence store and report builder run unchanged. `offline_runtime()` restores the plugin registry, environment and working directory afterwards.
