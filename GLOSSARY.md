# RedOps

RedOps orchestrates authorized penetration-testing engagements: a kill-chain pipeline (recon → scanning → vuln analysis → exploitation) against a scope-gated target, with operator approval required at destructive steps.

## Language

### Engagement

**Engagement**:
One run of RedOps against a target, from `start` through its kill-chain phases. Owns a Goal, a set of Objectives, and everything recorded in the Ledger during that run.

**Target**:
The scope-gated system (domain/IP/port) an Engagement is authorized to act against, validated by the Scope Gate before any tool runs.

**Runbook**:
A named policy/profile constraining what an Engagement may do: which phases are allowed, which Capabilities are excluded, and the minimum OPSEC level.

### Knowledge model

**Fact**:
The canonical, kernel-native unit of knowledge produced during an Engagement (`k_facts`): engagement, fact type, phase, a `trust_score`, and payload data.
_Avoid_: Finding (legacy/deprecated synonym — see note below).

**Finding**:
_Deprecated, in favor of Fact._ The legacy operational record (`mm_findings`): type, target, evidence, severity, state. Every Finding is still mirrored into `k_facts` as a Fact (at a fixed default `trust_score` of 0.2), but the two are read and written through separate, unreconciled APIs (`get_findings`/`write_finding` vs. `get_facts`/`add_fact`); most of the codebase still goes through the Finding path. Treat "Finding" as the term in use today, "Fact" as where the model is headed.

**Evidence**:
The raw tool command/response that produced a Fact, stored separately from the Fact itself and linked by `fact_id` and `operation_id`. Exists so any claim's provenance can be replayed, not just asserted.

**Relation**:
A typed edge between two Facts — `corroborates`, `affects`, `param_of`, `hosted_on`, `enables`, `requires`, `yields`. A `corroborates` edge raises the corroborated Fact's `trust_score`.

**trust_score**:
A 0.0–1.0 confidence value on a Fact, raised by independent corroboration. Distinct from `confidence` and `state` (below) — see **Confidence model**.

### Confidence model

Facts/Findings carry three overlapping but distinct confidence notions. They are not the same thing and should not be collapsed:

**state**:
The lifecycle stage of a Finding — `observed` → `verified` → `reportable`. Answers "how far along is this in the pipeline."

**confidence**:
The legacy coarse rating (`LOW`/`MEDIUM`/`HIGH`) tied to `state`, used by the Planner's revisit/sufficiency checks. Answers "how sure was the tool that produced this."

**trust_score**:
The fine-grained, corroboration-driven score on the kernel-native Fact. Answers "how much independent evidence backs this now." This is the newer, more precise signal; `confidence`/`state` are the older ones it's meant to eventually replace, but no single source of truth exists yet.

### Planning & execution

**Capability**:
An abstract action type (e.g. `port_scan`, `web_vuln_scan`) with declared prerequisites (`requires`), produced finding types, a minimum OPSEC level, and a phase. Resolved to a concrete tool adapter by the Plugin Registry.

**Task**:
One planned unit of work — a Capability, a target, and options — produced by the Planner and consumed by the Execution Engine.

**ExecutionPlan**:
The Planner's output for a planning step: a single Task, a ParallelTaskGroup, or a gate requirement.

**Planner**:
The deterministic, graph-walk tool-selection path: walks the Capability dependency graph (`get_unblocked`) and optionally LLM-ranks candidates. Falls back to this path whenever an LLM route is unavailable.

**CyberAgent**:
The LLM-in-the-loop tool-calling path: an LLM selects and calls tools (named via `_TOOL_ALIASES`, mapped onto Capability ids) per Objective. Preferred over the Planner when an LLM route is available; returns `None` to hand control back to the Planner transparently, including mid-engagement.

**Execution Engine**:
The single Policy Enforcement Point for every tool invocation, from either the Planner or CyberAgent path. Runs the Scope Gate and OPSEC policy checks, enforces prerequisite/gate requirements, and is the only writer to the Ledger and to the operation↔Fact link.

**Operation**:
One tool run, identified by `operation_id`, recorded in the Ledger and the Replay Log.

**Replay Log**:
The record (`k_replay`) of an Engagement's Operations in order, durable enough that `rebuild_plan` can deterministically re-run the Engagement.

**Ledger**:
The append-only audit record of everything the Execution Engine does.
_Avoid_: OperatorLog as a synonym — see **Known inconsistencies**.

### Goals & objectives

**Goal**:
The top-level objective of an Engagement (`goal_description`), decomposed into Objectives.

**WorkflowObjective**:
The kernel-persisted representation of one Objective (`pending`/`active`/`completed`/`failed`/`skipped`), with `done_when`/`success_criteria` and an optional `requires_gate`, stored durably by the WorkflowStore.
_Avoid_: treating this as the same thing as the orchestrator's objective below — see **Known inconsistencies**.

**Gate**:
An operator-approval checkpoint. Can apply to a whole Objective or to a single investigation Step.

**Operator question**:
A decision other than approve/decline that a running task needs from the operator, raised by an adapter (`OperatorInputRequired`, e.g. `CaptureSilent`) and held by `OperatorInputBroker` until answered. Only the asking task waits.
_Avoid_: calling it a Gate; a gate decides whether a phase may run, a question decides what a task does next.

### Modes and output

**No-LLM mode**:
An Engagement run with `--no-llm` / `REDOPS_LLM_ENABLED=false`: no model is built or called, goal text is ignored, Objectives come from the Runbook templates and the Planner keeps its default order. Part of the plan digest, so it is confirmed with the plan. See `docs/no-llm-mode.md`.

**Handoff package**:
The three files written per Engagement under `<reports_dir>/<engagement-id>/`: `report.md` for a person picking the work up, `findings.json` for other tools and `summary.json` (the run result, used to rebuild the others). Built by one function, so the run, the CLI and the TUI agree. See `docs/handoff-report.md`.

**Not covered**:
The section of the report (and the TUI line) listing what a reader must not assume was tested: capabilities that never ran and why, failed Objectives, incomplete runs, declined Gates, missing tools.

### Investigation

**FindingQueue**:
A priority queue of Findings awaiting investigation, ordered by severity × confidence × exposure × exploitability.

**InvestigationDriver**:
Drains the FindingQueue through the Investigator after an Engagement's Objectives finish.

**Investigator**:
Runs a fixed Playbook per finding type (e.g. `exposed_path`, `sqli_param`, `missing_auth`) rather than an LLM-generated plan.

**Playbook**:
A small, hardcoded, ordered list of Steps for one finding type.

**Step**:
One Playbook action. Kind `read` runs automatically; kind `exploit` requires explicit operator approval (gated per-step, not per-Objective).

**StepResult / Investigation / InvestigationResult / DrainReport**:
A Step's outcome (which may spawn nested child Findings, bounded by depth/budget) → one finding's full investigation pass → its result → the batch summary across a FindingQueue drain.

### Decision making

**DecisionEngine**:
Splits "propose the question" from "judge it": a cloud LLM phrases a question as binary yes/no; a local model answers it, and the answer is parsed into a probability used as the score.

**Laya**:
The intended future local decision model for the "judge it" half of DecisionEngine — not yet built. `OllayaProvider` is a typo of "Ollama" that currently stands in for Laya by calling a plain local Ollama chat model; it is not Laya itself, and has no calibration or specialization beyond whatever the configured Ollama model does by default. Treat today's `OllayaProvider` as a placeholder, not a finished "System 1," until Laya is actually implemented (see `docs/adr/0004`).

## Known inconsistencies

Recorded here rather than silently resolved, since fixing them wasn't in scope for this pass:

- **`Ledger` vs `OperatorLog` naming collision**: `kernel/ledger.py` aliases `OperatorLog = Ledger`, but `runtime.py` separately imports a *different* `OperatorLog` from `orchestrator/operator_log.py`. Two unrelated classes share a name. Needs a rename, not a glossary fix.
- **Two unreconciled Objective representations**: `WorkflowObjective` (kernel-persisted, lowercase status) and the orchestrator's in-memory objective, read via `orchestrator.get_active_objective()` and checked against uppercase statuses (`"COMPLETE"`/`"ACTIVE"`/`"FAILED"`) in `agent_loop.py`. The WorkflowStore does not appear to be called from AgentLoop/CyberAgent — plausibly unwired or half-integrated.
- **`ExecutionGraph`** (GraphNode with `PENDING`/`RUNNING`/`COMPLETE`/`FAILED`/`SKIPPED` status, writing to `mm_graph_state`) appears to be dead code: not referenced by AgentLoop, Planner, or Execution Engine as of 2026-11. Candidate for removal rather than a live domain concept. Note it is a *third*, independent status vocabulary (distinct from both WorkflowObjective's and the orchestrator's objective statuses).
- **`Planner._llm_rank`** has a fallback branch (when `self._decision` is falsy) that reassigns `ctx` but never calls `_render_ranking_prompt`/`_parse_ranking` or returns a value — `plan()` destructures its result as `ranked, llm_options`, which will raise on the implicit `None`. This is a functional bug, not a terminology issue, but is noted here since it was surfaced during this pass.
- **`AgentLoop`'s graph-walk comment is stale, not the branch itself**: the inline comment at the "CyberAgent became unavailable mid-run" break claims to "fall back to graph-walk for remaining" objectives, but the code there just `break`s out of the per-objective loop — it never calls `_plan`/`_execute`. The graph-walk path (`_plan`/`_execute`/`_update_memory`/`_settle_objective`) is genuinely live, but only as the path `run()` takes *before* any CyberAgent iteration, when `CyberAgent.is_available()` is false at the start of an engagement (no LLM route reachable) — not as a mid-engagement fallback. Worth fixing the comment; not fixed in this pass.
- **No free local-equivalent Ollama model exists anymore**: `REDOPS_LOCAL_REASONING_MODEL`/`REDOPS_LOCAL_CODE_MODEL` assume a genuinely local, offline Ollama model is pulled. As of late 2026, Ollama moved all accounts to pay-as-you-go, so a fresh `ollama pull` of a convenience model (e.g. `gemma4:31b-cloud`) actually proxies to Ollama's paid cloud API — it fails with HTTP 402 even when `REDOPS_OLLAMA_BASE_URL` points at a genuinely local daemon. This isn't a RedOps bug; anyone running this without an Anthropic API key needs to explicitly pull a non-`-cloud`-suffixed model to get real local fallback.
- **A gate-blocked capability can be re-offered to the Planner in a tight retry loop**: observed live against a DVWA target (`web-surface` runbook) — with `cve_correlation` gated and declined every time (no interactive gate handler), the Planner kept re-selecting the exact same blocked capability roughly 48 times over ~35s before the engagement finally completed, rather than giving up on it after the first decline. (Addressed by `LoopGuard` duplicate detection, see `docs/task-contract.md`.) Looked like `PlannerConfig.max_loop_iterations` (default 50) is what eventually stopped it, not any decline-aware logic.

### Resolved in this pass (2026-11-26)

- ~~`CyberAgent._TOOL_LIST`/`_TOOL_ALIASES` duplicating `CAPABILITY_REGISTRY`~~ — alias resolution (binary/tool name → capability id) now lives once, as `TOOL_ALIASES` in `capability_registry.py`, validated against `CAPABILITY_REGISTRY` at import time. CyberAgent imports it rather than hand-maintaining a copy. `_TOOL_LIST`'s prompt descriptions/option-hint strings remain CyberAgent-local presentation data — that's not duplicated vocabulary, just prose the registry has no field for.
- ~~CyberAgent reaching into `Planner._make_task` via duck-typed proxies~~ — `Planner.make_task(capability, engagement, target_type, ...)` is now a public seam taking real domain objects; `_CapabilityProxy`/`_PlannerInputProxy` are deleted.
- ~~`OllayaProvider` claiming the `LLMProvider` interface~~ — it no longer subclasses `LLMProvider`; its interface is just `decide()`/`is_available()`.
- ~~Orchestrator constructing `OllayaProvider` directly from settings~~ — `LLMRouter.get_provider("DECISION")` is now the one seam that builds it.
