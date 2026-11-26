# Fixed playbooks for per-finding investigation, not an LLM loop

Initial recon/scanning is driven by CyberAgent, an LLM tool-calling loop that picks its own next action. Per-finding follow-up investigation (verifying and optionally exploiting a specific finding type like `sqli_param` or `missing_auth`) deliberately does *not* use that same free-form loop. Instead, the Investigator runs a small, hardcoded, ordered Playbook of Steps per finding type, auto-running read-only steps and holding every `exploit`-kind Step for explicit operator approval, per step rather than per objective. We chose a fixed playbook here, where we chose an LLM loop for recon, because investigation steps are where destructive/exploit actions actually happen — recon's LLM-driven exploration has low blast radius (it does not exploit anything), while an LLM freely deciding exploitation steps against a live target does not.

## Considered Options

Extending CyberAgent's LLM loop to also drive investigation was rejected: it would let a model decide exploitation chains without a human in that specific loop, and would also need child-finding-driven recursion depth/budget bounds re-derived per objective rather than per playbook.

## Consequences

Adding a new finding type requires writing a new Playbook by hand (not just updating a prompt or registry), and the Investigator's behavior for that type is exactly whatever the Playbook's authors enumerated — no step the Investigator wasn't explicitly given will ever run.
