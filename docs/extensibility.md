# Extending RedOps: tools, workflows and the agent's context

This page is the map. Each part has its own page with the details.

## What an engagement does, in order

1. **Plan and confirm.** `redops plan` shows the capabilities, scope, OPSEC level, the model and its context budget,
   and any `--workflow` file. `redops start` runs only the plan whose digest you confirmed.
2. **Workflow (optional).** With `--workflow FILE`, the workflow runs first. It needs no model.
3. **Baseline scan.** A deterministic port scan of the target.
4. **Objectives.** For each objective of the runbook, `CyberAgent.run_objective` loops, at most 20 iterations and 40
   tool calls: it builds the prompt from the fact store, asks the model for **one** JSON reply, checks it, runs it through
   the engine, and puts the outcome into the next prompt as `LAST ACTION RESULT`. Three unusable replies in a row end the
   objective. After an objective, hosts it discovered are scanned too (`docs/recon-fanout.md`).
5. **Investigations.** Fixed playbooks run against what was found, with no model.
6. **Report.** Findings, what could not run and why, the workflow result.

Everything that runs, whoever chose it (the operator, a workflow, the model, a playbook), goes through the same
`TaskExecutor` and `ExecutionEngine`: scope, OPSEC, approval gates, timeouts, the audit ledger and `LoopGuard`.
Extending RedOps never adds a second way to run something.

## What the model sees, and what it may reply

`docs/context-management.md` has the details. In short, each iteration the prompt holds the goal and scope, the
objective, the capability runs so far, how earlier objectives ended, the last three actions, and the findings inside a
fence marked as untrusted data. How many findings fit comes from the model's context window (a table of known models, or
`REDOPS_MODEL_CONTEXT_WINDOWS` / `local_context_tokens` for local ones), and you can set it with `--context-budget` or the
*Context size* control in the TUI. Nothing is ranked by trust or severity.

The model replies with exactly one of:

| Reply | Meaning |
|---|---|
| `{"tool": "port_scan", "options": {...}}` | Run that capability. The engine picks the best installed tool. |
| `{"tool": "port_scan", "use": "rustscan", "options": {...}}` | Same, with one tool named. Only listed when a capability has several installed tools; refused if the tool is not installed, does not provide it, or the OPSEC level excludes it. Recorded as `tool_pinned`. |

Several capabilities have an alternate tool that is used only when named with `use` (its priority is lower than the default):

| Capability | Default | Alternates (`use`) | Notes |
|---|---|---|---|
| `port_scan` | `rustscan` | `naabu` | `naabu` has no nmap hand-off, so findings carry no service, version or CPE (no CVE lookup) |
| `web_path_discovery` | `ffuf` | `gobuster`, `gau` | `gau` is passive (Wayback, CommonCrawl, OTX, urlscan): it sends nothing to the target and reports historical URLs as medium-confidence `web_path` findings with no live status |
| `web_param_discovery` | `form_crawler` | `katana` | `katana` crawls JS and HTML and reports URLs that carry a query string as `web_param` |

The `exploitation` capability takes an optional `cookie` (`name=value`) for paths that need a logged-in session.
| `{"workflow": "web-recon"}` | Run an installed workflow as one action. |
| `{"propose_workflow": "<yaml>"}` | Only if `workflow_proposals_enabled`. Saved for you; it cannot run until you approve it. |
| `{"suggest_finding": {"title", "severity", "reason", "evidence": [ids]}}` | Record something no tool confirmed. Needs the ids (`#id` in the findings) of tool-produced findings as evidence; stored flagged and unconfirmed. See `docs/finding-suggestions.md`. |
| `{"done": true, "summary": "..."}` | The objective is finished. |

## Add a tool

Describe the command in YAML (`docs/tool-manifests.md`) and put it in `~/.redops/tools/`:

```
cp redops/tools/examples/assetfinder.yaml ~/.redops/tools/
redops tools check
```

The loader registers an adapter, a discovery entry and the option allowlist from the file. A manifest implements an
existing capability and can read lines, JSON, regex or XML output and run several commands in order
(`docs/tool-manifests.md`); a new capability, or a tool that needs real logic, is still a Python adapter. To have `redops tools install` fetch the binary, add it to the lock (`docs/tool-install.md`).

## Add a workflow

Write a YAML file (`docs/workflows.md`), check it, and run it or install it:

```
redops workflow validate my-workflow.yaml          # shows everything it can run and the most runs it can cause
redops plan TARGET --workflow my-workflow.yaml     # the operator's way: it runs first
cp my-workflow.yaml ~/.redops/workflows/           # the model's way: it can now reply {"workflow": "my-workflow"}
```

Three examples ship in `redops/workflows/examples/`: `web-recon` (conditions, `else`, `foreach`), `subdomain-to-web`
(a chain that stops when a step finds nothing) and `vuln-triage` (a capped `repeat_until` and a pinned tool).

## Give the model notes for a job

A knowledge pack is a few markdown notes the model reads for one job, chosen by you with `--knowledge`
(`docs/knowledge-packs.md`). They are guidance only and cannot change tools, scope or approvals.

## Where things live

| What | Where | Override |
|---|---|---|
| Built-in tool manifests | `redops/tools/*.yaml` | |
| Your tool manifests | `~/.redops/tools/*.yaml` | `REDOPS_TOOLS_DIR` |
| Installed workflows | `~/.redops/workflows/*.yaml` | `REDOPS_WORKFLOWS_DIR` |
| Workflow proposals waiting for you | `~/.redops/workflows/proposed/` | |
| Tool binaries from `redops tools install` | `~/.redops/bin` | `REDOPS_BIN_DIR` |
| Pinned releases and checksums | `redops/toolchain/tools.lock.json` | |
| Knowledge packs | `redops/knowledge/library/` and `~/.redops/knowledge/` | `REDOPS_KNOWLEDGE_DIR`, `REDOPS_KNOWLEDGE_PACKS` |

## What does not change

- Scope, approvals, OPSEC and limits come only from the engagement config and the engine. A tool manifest, a workflow
  or a proposal cannot set them, and the checks that refuse such keys run when the file loads.
- Files are written by operators. The model can only propose a workflow, and a proposal never runs before you approve it.
- Text from targets is data: invisible and direction-control characters are removed, and it stays inside the fence.
- Every loop has a ceiling, in the file and in code.
