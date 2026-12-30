# Changelog

Release notes follow [Keep a Changelog](https://keepachangelog.com/): add a line under **Unreleased** in every PR
(`Added`, `Changed`, `Fixed`, `Security`), and rename it to the version and date when releasing.
Bump `version` in `pyproject.toml` in the same commit.

## Unreleased

### Security
- Text from targets is stripped of invisible Unicode (tag characters, variation selectors, zero-width and bidi controls, C1 controls, soft hyphen) before it reaches the model, so hidden instructions in a banner, page or form field no longer pass `sanitize_untrusted`.

### Added
- The model can name the tool for a capability: when several installed tools provide it, the prompt lists them (`tools: rustscan (default), ...`) and a reply may add `"use": "<tool id>"`. The harness refuses a tool that is not installed, does not provide the capability or is excluded by the OPSEC level, tells the model which tools are valid, passes the pin to the engine, and records `tool_pinned` in the audit ledger. `PluginRegistry.tools_for()` lists the choices.
- Examples and a guide: `docs/extensibility.md` (the engagement loop, what the model may reply, how to add a tool or workflow, where files live), a sample second tool manifest (`redops/tools/examples/assetfinder.yaml`), and two more example workflows (`subdomain-to-web`, `vuln-triage`). A test keeps every example valid.
- External tool binaries are pinned and installed with the repo (`docs/tool-install.md`): `redops/toolchain/tools.lock.json` lists each release per platform with its SHA-256; `redops tools install [NAME...]` downloads, verifies the hash before opening the archive, and installs only the named file into `~/.redops/bin` (`REDOPS_BIN_DIR`), which RedOps adds to `PATH` itself; `redops tools check` shows what is present. Nothing is downloaded on `pip install`, and an entry with no checksum is skipped. A new `Dockerfile` builds the CLI image from the lock and fails if a checksum does not match. `ffuf` is pinned now (the same release `Dockerfile.test` uses); `httpx`, `subfinder`, `dnsx` and `nuclei` are listed and get their pins from the new `Update tool lock` workflow, which opens a pull request with versions and checksums taken from each project's own published checksum file (`scripts/update_tools_lock.py`).
- Workflow files (`docs/workflows.md`): YAML chains of capabilities with conditions (`when`, `else`, `on_failure`) and loops (`foreach` over findings, `repeat_until`), each loop with a required ceiling. `redops workflow validate FILE` checks a file and shows everything it can run and the most runs it can cause. The runner sends every step through the same executor and engine as the model's tool calls (scope, OPSEC, gates, audit, `LoopGuard`); `redops start --workflow FILE` runs one at the start of an engagement (shown in the plan; the plan digest covers the file). Installed workflows (`~/.redops/workflows`, `REDOPS_WORKFLOWS_DIR`) are also a model tool: the model replies `{"workflow": "<id>"}` and gets back one short result summary. With `workflow_proposals_enabled` (off by default) it can reply `{"propose_workflow": "<yaml>"}`; that is validated and saved for the operator, and cannot run until `redops workflow approve ID` (also `list`, `proposals`, `show`, `reject`).
- The operator can choose how much finding data the model is shown (`docs/context-management.md`): a *Context size* textbox with a slider (`↑`/`↓`) in the TUI's new-engagement form, `b` in the cockpit to change it for a running engagement (applies from the next agent iteration, recorded in the audit ledger as `context_budget_changed`), and `--context-budget` on `redops plan` and `redops start`. The range comes from the model's window; the plan shows the budget and its digest covers it.
- Host fan-out: the hosts that `subdomain_enum` / `dns_resolution` discover are now scanned, not only the engagement target. When an objective that runs `port_scan` finishes (domain targets), every discovered host runs `port_scan`, `http_probe`, `web_path_discovery` and `web_param_discovery` (those the objective names) against its own ports and paths, through the same engine, so scope, policy, opsec and gates apply. There is no host cap. Every host gets a logged decision (`HostFanout` event and `host_fanout` ledger record): scheduled, or skipped with the reason (out of scope, denied, resolves into a denied range, no DNS address, already scanned). Hosts skipped for scope are kept as `out_of_scope_host` findings and are never touched; a failed per-host step is listed under **Not covered** and makes the run `partial`. See `docs/recon-fanout.md`.
- `http_probe` capability (adapter `httpx`, ProjectDiscovery): after the port scan, probes the open ports for HTTP and reports `web_host` findings (URL, status, title, server, technologies, redirect target). Redirects are followed only within the same host and update checks are off. Part of the first recon objective of the `web-surface`, `api-audit` and `full-pentest` chains; needs the `httpx` binary, otherwise it is listed as not run.
- Tool manifests: a command-line tool for an existing capability is described in YAML and registered as an adapter, from `redops/tools/*.yaml` (built in) or `~/.redops/tools/*.yaml` (operator-installed, `REDOPS_TOOLS_DIR` overrides). `subfinder` is the first, replacing its Python adapter with identical findings. See `docs/tool-manifests.md`.
- `ExecutionEngine.scope_gate` and `ExecutionEngine.audit()`, and `Planner.make_task(target=, overrides=)`, for work against a host other than the engagement target.

### Changed
- The local model's default context size is 32768 tokens (`local_context_tokens`, was 4096) and a local Ollama server is now asked for that length on every request (`options.num_ctx`), so the prompt is sized for the window the server really uses. On a GPU with under 24 GiB of VRAM lower `REDOPS_LOCAL_CONTEXT_TOKENS`.
- The agent's planning context is built within the model's window instead of a fixed 2000 words (`docs/context-management.md`): identical findings collapse with a count, every finding type gets a share (types the objective can produce first), and whatever is cut is counted in one closing line. The context also shows how earlier objectives ended and the last 3 actions. Tokens are counted with a conservative estimate that a real tokenizer can replace. New settings: `model_context_windows`, `local_context_tokens`, `context_budget_tokens`, `context_share`.
- `CyberAgent` runs capabilities through a shared `TaskExecutor` (`redops/core/task_executor.py`); behaviour is unchanged. `PluginRegistry.resolve()` takes an optional `tool_id` and `Task` an optional `tool_id` pin: only that tool is considered, with no fallback, and it must be installed and meet the OPSEC level. Nothing sets a pin yet.
- The standalone `nmap` port-scan adapter is removed. `rustscan` is the only `port_scan` tool; it still runs the `nmap` binary (`-sV`) on just the ports it found, so `nmap` stays a runtime dependency. Without `rustscan`, `port_scan` is unavailable.

### Fixed
- RustScan's findings keep nmap's CPE, so CVE lookup runs; services skipped for want of a CPE are listed under **Not covered** (#33).
- Investigation playbook steps send options their capability accepts, and a rejected step blocks only that finding instead of failing the run (#34).
- Findings are promoted past `observed`: the lifecycle now runs after the finding is stored and a `RelationStore` is wired (#35).
- `redops status` and `redops findings` read the findings store and the run summary instead of ORM rows nothing writes (#36).

### Added
- No-LLM mode: `redops start --no-llm` / `redops plan --no-llm` (or `REDOPS_LLM_ENABLED=false`) builds and calls no model. Goal text is ignored, objectives come from the runbook templates and the planner keeps its default order. The preflight plan shows `LLM : OFF` (part of the confirmed digest) and the ledger records an `llm_mode` event. See `docs/no-llm-mode.md`.
- Handoff package per engagement, `<REDOPS_REPORTS_DIR>/<engagement-id>/`: `report.md` (run mode and verdict, scope and rules of engagement, a **Not covered** list, findings to work on with evidence, provenance and what to re-run, a per-host attack-surface table), `findings.json` (versioned `redops.findings/1`, adds `group`, `confirmed`, `recheck`) and `summary.json`. Written at the end of a run, by `redops report` and from the TUI through one function. See `docs/handoff-report.md`.
- TUI page 5, Findings: issues to work on or attack-surface facts, the selected finding's evidence and how to look again, what was not covered; `e` exports the package. Bridge methods `findings` and `export`.
- `summary["report_md"]` and `summary["report_dir"]` on the run summary.
- Continuous, cross-request traffic analysis: the traffic analyzer now reads only requests it has not analyzed (saved Caido cursor plus analyzed request ids, per engagement), keeps watching a live Caido until it has been silent for `REDOPS_CAPTURE_SILENCE_THRESHOLD_S` (or `REDOPS_CAPTURE_WATCH_S`, default 600 s, ends), and builds a per-engagement endpoint model (`core/endpoint_model.py`, kernel migration v5: `k_endpoints`, `k_traffic_state`, `k_traffic_seen`, `k_traffic_reported`; object ids and credentials stored only as keyed hashes). New passive detections in `core/traffic_checks_access.py`: `idor_candidate`, `access_control_issue` and `ssrf_candidate` findings (cross-identity object reads, enumeration, unauthenticated access, admin routes, same-role divergence, SSRF-shaped parameters, open redirects, method override, mass assignment) plus JWT `alg: none`/no expiry, missing CSRF protection, GraphQL introspection and reflected forwarding headers. Optional named identities (`identities.json` in the capture directory) raise IDOR confidence; without them results degrade to low-confidence candidates. The `no_new_traffic` silence reason is now used. Passive only: nothing is sent to the target and candidates are not confirmed. See `docs/traffic-analyzer.md`.
- `web-surface` and `api-audit` now run the passive traffic analyzer as their last objective (domain, IP and URL targets). When its capture is silent (nothing configured, no request for the target within `REDOPS_CAPTURE_SILENCE_THRESHOLD_S`, default 120 s, or an unreadable source) the operator is asked to wait, import a HAR file, skip or abort, instead of a quiet failure. New `CaptureSilent` and `OperatorAnswered` events, `core/operator_input.py` broker, CLI prompt, TUI Cockpit keys (`w`/`i`/`s`/`a`) and bridge method `answer`; questions and answers are ledgered. See `docs/traffic-analyzer.md`.
- Client asset store and analysis: new passive `client_asset_analysis` capability (adapter `asset_analyzer`) that keeps the target's captured JS, CSS, HTML and source maps (whole bodies up to 5 MB, masked before writing, content-addressed under `REDOPS_ASSET_DIR`, indexed in the new `k_assets` table, kernel migration v4) and reports `exposed_secret` and `client_side_vulnerability` findings: leaked keys, DOM XSS candidates, postMessage without origin checks, tokens in web storage, source maps, internal hosts, missing SRI, `target=_blank`, and inline scripts under `'unsafe-inline'`. Unchanged files are not reported twice. New `CaidoSource.fetch_assets`. See `docs/traffic-analyzer.md`.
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

### Changed
- The graph walk closes an objective only when none of its capabilities can run any more (it used to stop as soon as one success criterion held, and to end the whole engagement when the active objective had nothing runnable). Capabilities that never ran are listed with the reason; the run ends `partial` (some did not run) or `failed` (an objective where nothing could run) instead of `complete`, and the verdict lists them as `not run:`. New `unrun_capabilities` on the run summary and `EngagementResult`.
- The run's JSON report moved from `report_<id>.json` next to the scope file to `<REDOPS_REPORTS_DIR>/<id>/findings.json`; `summary["report"]` names it. `redops report` writes the package; `--output` is optional and takes a folder or a single `.md` / `.json` file.

### Fixed
- A failed model check of a goal condition (`DecisionEngine.verify_condition`) returned 0.0, which counted as a confident "no" and skipped the string-match fallback. It now returns `None` (unknown) and the fallback runs.
- `web-surface` and `api-audit` on domain/ASN targets now run `web_param_discovery`, the prerequisite of
  `web_vuln_scan`, so the OWASP checks are no longer skipped.
- Planning context truncation could drop the closing untrusted-data fence; whole finding lines are now trimmed instead.
- TUI kill chain now matches the engagement's real stages: phases with nothing to run for the target type (recon on an
  IP) are no longer listed, the gated phases are the ones the plan shows, a gate the operator already answered no longer
  shows as pending, and a declined phase reads DECLINED instead of DONE. Objective stream lines name the objective,
  findings with no playbook are no longer listed as investigations, and the written report path is shown.


### Removed
- The Textual TUI (`redops/tui/app.py`) and the `textual` dependency.
