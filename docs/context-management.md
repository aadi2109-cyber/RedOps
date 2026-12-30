# Context management

What the agent's model reads about the engagement, and how much of it.

## What the model sees each iteration

`CyberAgent` rebuilds the planning context from the store on every iteration (there is no chat history),
through `FactStore.get_planning_context`. In order:

1. **CAPABILITY RUNS** and **CAPABILITY SUMMARIES**: what ran, partly ran, found nothing or failed.
2. **EARLIER OBJECTIVES**: how each finished objective of this engagement ended (up to 5).
3. **RECENT ACTIONS**: the last 3 actions with their results, newest first.
4. **ATTACK SURFACE**, inside the fence marked as target-controlled data only (unchanged from before).

Sections 1 to 3 are written by the engine and always shown. Text that came from a tool or a target is
sanitized (control characters, invisible Unicode, the fence marker). Section 4 gets what is left of the budget.

## How findings are chosen

`redops/kernel/context.py`. Nothing is ranked by trust, severity or novelty, because nothing in RedOps can
certify those. The only inputs are type, repetition and recency:

- Identical findings collapse into one line with a count (`http://t/a (x5)`).
- Types the objective's capabilities can produce (`focus_types`) come first and get 3 lines for every 1 of
  another type. LLM-written objectives list no capabilities, so they have no focus types.
- Types take turns, so one noisy type cannot push the others out. Within a type the newest line comes first.
- What does not fit is counted, never cut silently: `… 212 more findings omitted (context budget): web_path 200, service 12`.
- If everything fits, everything is shown.

## How big the context may be

`redops/llm/model_profile.py` turns the model's window into a budget for each call:

```
available = window - reply tokens (1200) - the rest of the prompt - 10% of the window
budget    = min(available, clamp(25% of the window, 2000, 32000))
```

The window comes from, in order: `model_context_windows` (setting, exact model name), a built-in table of models whose
window was read from the provider's documentation (the Claude models in `AnthropicProvider`), the
`local_context_tokens` setting for a local Ollama model (default 4096, Ollama's default on a GPU with under
24 GiB of VRAM), and finally 8192. Models that are not in the table are not guessed.

When the run may fall back to the local model (`llm_cloud_fallback_policy=warn_and_fallback`), the smaller of the
cloud and local windows is used, because a prompt built for the larger one would not fit the smaller.

Settings (env prefix `REDOPS_`): `MODEL_CONTEXT_WINDOWS` (JSON object), `LOCAL_CONTEXT_TOKENS`,
`CONTEXT_BUDGET_TOKENS` (explicit budget; still limited to what the window has room for), `CONTEXT_SHARE`.

When the window leaves less than 2000 tokens for context the agent logs a warning with the numbers: raise
`LOCAL_CONTEXT_TOKENS` (and start the server with that context length) or use a larger model.

## Token counting

`redops/llm/tokens.py`. The default counter estimates 3 characters per token, which errs high. A real tokenizer can be
installed with `set_token_counter(...)` and every caller follows. No package is required.

## Not done yet

- Ollama calls still do not send a context size, so the server's own default applies. The budget assumes it matches `LOCAL_CONTEXT_TOKENS`.
- Rollups name types and counts only, with no status breakdown.
- The budget is not yet in the TUI or the audit ledger (the log line only).
