# Trust-scored Facts with corroboration edges

Most pentest tooling treats each scanner's output as an independent list of findings, each carrying only its own tool's confidence. RedOps instead stores Facts with a `trust_score` that rises specifically when an independent Fact `corroborates` it via a typed Relation — e.g. a vulnerability flagged by one scanner and independently confirmed by another earns a higher score than either alone. We chose this because a pentest's real risk signal is cross-tool agreement, not any single tool's self-reported confidence, and the legacy `confidence`/`state` fields on Findings couldn't represent that without conflating "how sure the tool was" with "how much independent evidence backs this."

## Considered Options

Raising a Finding's existing `confidence` field directly on corroboration was rejected: it would conflate a tool's self-reported certainty with cross-source evidence weight, and `confidence` is also used by Planner logic (e.g. `confidence_sufficient`) that assumes it reflects a single tool's assessment.

## Consequences

`trust_score`, `confidence`, and `state` are now three distinct, independently meaningful signals (see `GLOSSARY.md`) rather than one normalized number — code that needs "how much do we believe this" must pick the right one deliberately, not just read `confidence`.
