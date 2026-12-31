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

- Identical findings collapse into one line with a count (`http://t/a (x5)`). While finding suggestions are on
  (`docs/finding-suggestions.md`) each line also ends with the short id of its newest finding (`#33333333`), which is
  what the model cites as evidence; the ids are labels, not a ranking.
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
`local_context_tokens` setting for a local Ollama model (default 32768, what Ollama itself uses at 24 to 48 GiB of VRAM), and finally 8192. Models that are not in the table are not guessed.

When the run may fall back to the local model (`llm_cloud_fallback_policy=warn_and_fallback`), the smaller of the
cloud and local windows is used, because a prompt built for the larger one would not fit the smaller.

Settings (env prefix `REDOPS_`): `MODEL_CONTEXT_WINDOWS` (JSON object), `LOCAL_CONTEXT_TOKENS`,
`CONTEXT_BUDGET_TOKENS` (explicit budget; still limited to what the window has room for), `CONTEXT_SHARE`.

When the window leaves less than 2000 tokens for context the agent logs a warning with the numbers: raise
`LOCAL_CONTEXT_TOKENS` (and start the server with that context length) or use a larger model.

## Choosing the budget yourself

The automatic budget is a default, not a limit you cannot move. Three ways to set it, all inside the range the
model's window allows (lowest 2000 tokens, highest = window − reply − fixed prompt − 10%; a window too small for 2000
makes that one value the only choice):

- **TUI, new engagement form:** the *Context size* box takes `24000`, `24k` or nothing (automatic). `↑`/`↓` slide
  it by 5% of the range and the line under it shows the bar, the tokens and the share of the window. The plan you
  confirm shows `context budget`, and the plan digest covers it, so the run uses exactly what you confirmed.
- **TUI, cockpit:** `b` opens the same box for the running engagement. A new number applies from the agent's
  next iteration (the context is rebuilt every iteration) and is written to the audit ledger as
  `context_budget_changed` with the old and new values. It stays in force until the run ends.
- **CLI / environment:** `redops plan|start --context-budget N` or `REDOPS_CONTEXT_BUDGET_TOKENS=N`.

The budget only changes how much finding data the model is shown. It cannot change scope, approvals or limits.
A number above the window is lowered to the highest the window allows, and the TUI says so.

**Check the range you get.** When a run may fall back to a local model, the smaller of the two windows sets the range.
With the defaults (cloud model not in the built-in table = 8192, local window 32768) the cloud model's 8192 sets it; name
your model in `REDOPS_MODEL_CONTEXT_WINDOWS` to widen it. If your GPU has under 24 GiB of VRAM, lower
`REDOPS_LOCAL_CONTEXT_TOKENS` (the larger context needs more memory), and the form then says "range fixed by the local
fallback model". `REDOPS_LLM_CLOUD_FALLBACK_POLICY=fail` ignores the local window.

## The local server's context length

Calls to a local Ollama server now ask for `LOCAL_CONTEXT_TOKENS` on every request (`options.num_ctx`, which the
[Ollama API](https://docs.ollama.com/api/generate) lists as "Context length size (number of tokens)"), so the prompt is
sized for the window the server actually uses instead of its own default (4096 below 24 GiB of VRAM), which would cut a
longer prompt silently. Ollama cloud is not sent a value. A larger context uses more memory and the model reloads when the
value changes.

## Token counting

`redops/llm/tokens.py`. The default counter estimates 3 characters per token, which errs high. A real tokenizer can be
installed with `set_token_counter(...)` and every caller follows. No package is required.

## Not done yet

- Rollups name types and counts only, with no status breakdown.
- A run started from the TUI changes the process-wide `REDOPS_CONTEXT_BUDGET_TOKENS` (the TUI runs one engagement at a time), so a plan built in the TUI replaces a value set in the environment.
