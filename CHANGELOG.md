# Changelog

Release notes follow [Keep a Changelog](https://keepachangelog.com/): add a line under **Unreleased** in every PR
(`Added`, `Changed`, `Fixed`, `Security`), and rename it to the version and date when releasing.
Bump `version` in `pyproject.toml` in the same commit.

## Unreleased

### Added
- Client asset store and analysis: new passive `client_asset_analysis` capability (adapter `asset_analyzer`) that keeps the target's captured JS, CSS, HTML and source maps (whole bodies up to 5 MB, masked before writing, content-addressed under `REDOPS_ASSET_DIR`, indexed in the new `k_assets` table, kernel migration v4) and reports `exposed_secret` and `client_side_vulnerability` findings: leaked keys, DOM XSS candidates, postMessage without origin checks, tokens in web storage, source maps, internal hosts, missing SRI, `target=_blank`, and inline scripts under `'unsafe-inline'`. Unchanged files are not reported twice. New `CaidoSource.fetch_assets`. See `docs/traffic-analyzer.md`.
- `web-surface` and `api-audit` now run the passive traffic analyzer as their last objective (domain, IP and URL targets). When its capture is silent (nothing configured, no request for the target within `REDOPS_CAPTURE_SILENCE_THRESHOLD_S`, default 120 s, or an unreadable source) the operator is asked to wait, import a HAR file, skip or abort, instead of a quiet failure. New `CaptureSilent` and `OperatorAnswered` events, `core/operator_input.py` broker, CLI prompt, TUI Cockpit keys (`w`/`i`/`s`/`a`) and bridge method `answer`; questions and answers are ledgered. See `docs/traffic-analyzer.md`.
- HTTP traffic analyzer: new passive `http_traffic_analysis` capability (adapter `traffic_analyzer`) that analyzes traffic captured by a proxy, read from a running Caido (`caido-cli`) over GraphQL or from a HAR file in the capture directory. Reports missing security headers, cookie flags, CORS misconfiguration, secrets and credentials in URLs/bodies, cleartext credentials, version disclosure and stack traces, only for the target host, without storing secret values. It sends nothing to the target and is not in any runbook chain yet. See `docs/traffic-analyzer.md`.
- `host_discovery` now has an adapter (`nmap_discovery`, `nmap -sn`), so CIDR runbook chains can find live hosts
  before port scanning. It reports `live_host` findings and needs only the `nmap` binary.
- CyberAgent prompt contract: the tool list now comes from the harness (runbook, target type, opsec, installed
  tools; unavailable tools are listed with the reason), with a rules block and per-tool option keys. Each prompt ends
  with a `LAST ACTION RESULT` line (`<tool> -> <status>: <detail>`, or why a proposal was rejected), and a malformed or
  rejected reply is retried with the exact error and the expected format instead of an identical prompt. Replies
  are parsed strictly. Failed and blocked runs are now recorded, so the planning context's `FAILED OR BLOCKED` line works.
  `vuln_scan` is now offered to the agent. See `docs/agent-prompt-contract.md`.
- Scan first: with an LLM configured, a deterministic `port_scan` now runs before the first LLM call, and the LLM
  plans from its results. Uses `rustscan` when installed (then `nmap -sV` on only the open ports, if nmap is present),
  otherwise `nmap`. It is an ordinary task: scope-checked, gated and audited, and skipped (with the reason logged)
  when the runbook, target type or OPSEC level does not permit a port scan. New `priority` on `ToolMetadata`.
- Operator TUI rebuilt on OpenTUI (Bun) from the design reference: Cockpit, Stream, Scope and Audit pages and the plan
  modal, talking to the Python runtime through `redops/tui/bridge.py`. New `redops tui` command; see `docs/tui.md`.
- MVP hardening: task contract, LLM budget enforcement, evidence/replay provenance, persistence
  (migrations, integrity, backup/restore), operator plan preview and confirmation, status classification.
- Packaging: `pyproject.toml`, `constraints.txt`, CI, release-archive allowlist and inspector.

### Fixed
- `web-surface` and `api-audit` on domain/ASN targets now run `web_param_discovery`, the prerequisite of
  `web_vuln_scan`, so the OWASP checks are no longer skipped.
- Planning context truncation could drop the closing untrusted-data fence; whole finding lines are now trimmed instead.
- TUI kill chain now matches the engagement's real stages: phases with nothing to run for the target type (recon on an
  IP) are no longer listed, the gated phases are the ones the plan shows, a gate the operator already answered no longer
  shows as pending, and a declined phase reads DECLINED instead of DONE. Objective stream lines name the objective,
  findings with no playbook are no longer listed as investigations, and the written report path is shown.


### Removed
- The Textual TUI (`redops/tui/app.py`) and the `textual` dependency.
