# Workflows

A workflow is a YAML file that chains capabilities with conditions and loops, in the spirit of nuclei workflow
templates. The file is data; a small fixed engine (`redops/workflows/`) reads it. No model is needed to run one.

Check a file, and see everything it can run, without running anything:

```
redops workflow validate redops/workflows/examples/web-recon.yaml
```

See *Starting a workflow* and *Proposals* below for running one from `redops start`, and for how the model calls and
proposes workflows. `docs/extensibility.md` shows where workflows fit.

## The file

```yaml
id: web-recon                      # lowercase letters, digits, - and _
info: {name: Web recon, description: Probe web hosts}
steps:
  - id: ports                      # optional; names the step for `steps.ports.ok` and the report
    capability: port_scan          # a capability id (what `redops plan` shows)
    tool: rustscan                 # optional: pin one tool. Without it the engine picks the best installed one
    with: {ports: [80, 443]}       # options; only the keys the model is allowed to set for that capability
    when: "any(type='service')"    # optional condition; if false the step is skipped and `else:` runs
    then: [...]                    # runs after the step produced usable output (success, zero_results, partial)
    on_failure: [...]              # runs after it failed or was blocked
    else: [...]                    # runs when `when` was false
```

Two more kinds of entry run other entries repeatedly (three complete examples are in `redops/workflows/examples/`). Both **must** state a ceiling:

```yaml
  - foreach: "findings(type='web_host')"   # one run of `do` per matching finding
    as: host                               # name for the current finding: {host.port}, {host.target}
    max_items: 20                          # required, at most 50
    do: [{capability: web_path_discovery, with: {ports: ["{host.port}"]}}]

  - repeat_until: "count(type='vulnerability') >= 1"   # checked after each round
    max_rounds: 3                                      # required, at most 10
    values: [low, medium, high]                        # optional: round.value is the nth item, one round each
    do: [{capability: vuln_scan, with: {severity: "{round.value}"}}]
```

## Conditions

`when`, `repeat_until` and `foreach` use a small expression language (`redops/workflows/expr.py`). It is parsed
when the file loads and is never passed to `eval`.

- Values: numbers, `'strings'`, `true`/`false`, `[lists]`, and names: `host.port`, `round.index`, `steps.ports.ok`.
- Operators: `== != < <= > >=`, `~` (contains, ignoring case), `in`, `and`, `or`, `not`, parentheses.
- Finding functions: `findings(...)`, `count(...)`, `any(...)`, `values(field=..., ...)`. Arguments filter findings:
  `type`, `severity`, `state`, `target`, `port`, `path`, `tool`, `title`, `contains`. Text compares ignoring case,
  and a list matches any of its items: `any(type='vulnerability', severity=['high', 'critical'])`.
- `steps.<id>` holds `ok`, `status`, `findings` (how many it produced) and `ran`. A step that has not run yet reads as
  `ok: false, ran: false`.

A condition that cannot be evaluated at run time (comparing text to a number, say) skips that entry and marks the
run partial; it never stops the engine.

## What a file can not do

Everything is checked when the file loads, with the file name and the entry in the message:

- Capability names must exist, `tool:` must be a known tool that provides the capability, `with:` keys must be ones
  the capability allows, and any key that would set scope, approvals, OPSEC, limits or the target is refused.
- Placeholders such as `{host.port}` may only name loop variables in scope. Values taken from findings are
  target-controlled, so they go through the same option validation as a model's options, and then the engine's own
  cleaning.
- Loops need `max_items` / `max_rounds`; nesting is limited to 6 levels, a file to 100 entries and 64 KB, and the most
  capability runs a file can ever cause (every branch counted, loops at their ceilings) to 500. `validate` prints that
  number.

## How it runs

`WorkflowRunner` walks the entries in order. Each capability step goes through `TaskExecutor` and the
ExecutionEngine, exactly like a model's choice: the target is always the engagement's, scope and OPSEC are checked,
gated phases wait for the operator, the audit ledger records the task, and `LoopGuard` stops identical repeated work
(a repeat that would run the same call again is reported as skipped) and enforces its tool-call ceiling for the whole
workflow. Each decision (step run, condition result, skip, loop count) is also reported through an audit hook as a
`workflow_step` record.

The result lists every entry with its status (`success`, `zero_results`, `tool_error`, `scope_blocked`, `skipped`,
`refused`, `error`, ...) and finishes as `complete`, `partial` (something failed or was refused) or `stopped`
(cancelled, or a ceiling was reached).

## Starting a workflow

- **By the operator:** `redops plan TARGET --workflow FILE` shows the workflow in the plan (every capability it can run,
  any that scope would block, the most runs it can cause) and `redops start TARGET --workflow FILE` runs it first,
  before the objectives. The plan digest covers the file, so the operator confirms exactly the file that runs. The
  result is in the run summary and report; a workflow that fails or stops does not end the engagement.
- **By the model:** every workflow installed in `~/.redops/workflows/*.yaml` (`REDOPS_WORKFLOWS_DIR` overrides) is
  listed in the model's prompt with the capabilities it uses and its run ceiling. The model replies
  `{"workflow": "<id>"}`; the whole workflow counts as one agent action, every step goes through the engine as above,
  and the model gets back a bounded summary (status, then one line per step) and finds the findings in its next
  context. The same workflow with the same target is refused a second time in a row by `LoopGuard`. Only the operator
  installs files there.

## Proposals

Off by default. With `workflow_proposals_enabled: true` (`REDOPS_WORKFLOW_PROPOSALS_ENABLED=true`) the prompt also
describes the format and the model may reply `{"propose_workflow": "<the YAML>"}`, at most 3 times per engagement.

A proposal is validated like any file, so a bad one comes back to the model with the reason. A good one is saved under
`~/.redops/workflows/proposed/` (mode 0600, 20 pending at most), where nothing runs from it, and the model is told it
cannot run until the operator approves it. The operator then uses:

```
redops workflow proposals          # what is waiting
redops workflow show ID            # everything it can run and the most runs, then the file as proposed
redops workflow approve ID         # asks first (--yes without a terminal); the file is validated again as it is now
redops workflow reject ID
redops workflow list               # installed workflows and any file that failed to load
```

Approving moves the file into the installed directory, so a running engagement can call it from its next step.
`workflow_proposed`, `workflow_approved` (with the hash and whether the file was edited after it was proposed) and
`workflow_rejected` are written to the audit ledger. A proposal cannot set scope, approvals, OPSEC, limits or the
target, because the same load-time checks apply.
