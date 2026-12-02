# CyberAgent prompt contract

What the LLM is told, what it must send back, and what it gets back.

## Tools (built per run)
`_TOOL_LIST` in `redops/core/cyber_agent.py` names each tool by capability id. Per run, each is checked with
`Planner.permits` (runbook phases/exclusions, target type, opsec) and the plugin registry (an installed adapter
resolves). Usable tools are shown with their accepted option keys (from `LLM_OPTION_KEYS`) and an example;
the rest appear under `UNAVAILABLE TOOLS` with the reason and are refused if chosen. A `HARNESS RULES` block states
that scope, approvals, opsec and limits are decided by the harness and may not appear in options. Tests check that
every tool is a registered capability and every example key is allowed.

## Reply format
Exactly one JSON object: `{"tool", "category", "options"}` or `{"done": true, "summary"}`. The parser takes the
first object in the text (fences/trailing prose tolerated) and requires a string `tool` (or `done: true`), an
object `options`, and a string `summary`.

## Bad replies
Unparseable replies, unknown tool names, unavailable tools, rejected options (`validate_llm_options`) and loop-guard
refusals each count as one failure (three in a row end the objective). The next prompt carries the exact reason
and the expected format (or the accepted option keys), so the retry differs from the failed attempt.

## Results
Each prompt has `LAST ACTION RESULT`: `<tool> -> <status>: <n> findings` or `<tool> -> <status>: <error>`
(sanitized as untrusted text). Failed and blocked runs are recorded and show in the planning context as
`FAILED OR BLOCKED: tool (status)` unless the tool later ran usably. Recording a failure never satisfies a
prerequisite. Findings stay inside the fenced `UNTRUSTED OBSERVED DATA` block; an over-budget context drops whole
finding lines, never the fence.
