# Single Policy Enforcement Point for tool execution

RedOps has two independent paths for deciding *what* to run next — the deterministic Planner (graph-walk over Capabilities) and the LLM-driven CyberAgent (tool-calling loop) — and either can be active for a given Objective, including switching mid-engagement when an LLM route becomes unavailable. Rather than give each path its own execution logic, both are required to funnel every actual tool invocation through one Execution Engine, which is the only place that runs the Scope Gate and OPSEC policy checks, enforces gates, and writes to the Ledger. We chose this so that giving CyberAgent more autonomy (an LLM picking its own tools) can never translate into bypassing scope or OPSEC guardrails — the LLM can choose *what* to call, never *whether it's allowed to run*.

## Consequences

Adding a third planning path (or changing CyberAgent's tool-calling mechanism) must still route through the Execution Engine to inherit scope/OPSEC/gate enforcement for free; bypassing it would silently remove these guarantees for that path.
