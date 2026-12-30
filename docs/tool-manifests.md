# Tool manifests

A tool manifest describes one command-line tool for one **existing capability** in YAML. At startup the
loader (`redops/tools/loader.py`) validates it, builds an adapter for it and registers that adapter,
its discovery entry and its metadata, so it behaves like a hand-written adapter from then on: same
scope checks, OPSEC, approval gates, timeouts, cancellation and audit ledger.

Where manifests are read from:

- `redops/tools/*.yaml` — built in (currently `subfinder.yaml`). A broken built-in manifest is a bug and stops startup.
- `~/.redops/tools/*.yaml`, or the directory in `REDOPS_TOOLS_DIR` — installed by the operator. A broken file is
  reported and skipped; the others still load. An operator manifest cannot replace a tool that is already registered.

Manifests are written by operators, never by the model. A manifest runs a program you chose, so treat it
like installing that program.

See also `docs/extensibility.md` for how manifests, workflows and the agent fit together.

## Example (`redops/tools/subfinder.yaml`)

```yaml
schema: 1
id: subfinder
capability: subdomain_enum          # must already exist in CAPABILITY_REGISTRY
description: subfinder - passive subdomain discovery
binary: subfinder                   # a bare name found on PATH
version_flag: ["-version"]
risk: LOW                           # LOW | MEDIUM | HIGH | CRITICAL; missing means HIGH
timeout_seconds: 90
input_types: [domain]
output_schema: subdomain_list
command:                            # an argv list, never a shell string
  - subfinder
  - -d
  - "{target}"
  - -silent
  - -o
  - "{output_file}"
output:
  format: lines                     # lines | jsonl | json
  file: true                        # read {output_file} instead of stdout
  hash_of: evidence                 # record (default) | evidence: what raw_output_hash covers
  finding:
    type: subdomain
    target: "{line:lower}"
    title: "{line:lower}"
    description: Subdomain discovered by subfinder
    severity: info                  # critical | high | medium | low | info; anything else becomes medium
    evidence:
      type: subdomain
      value: "{line:lower}"
      confidence: MEDIUM
```

## Fields

| Field | Notes |
|---|---|
| `schema` | Must be `1`. Unknown fields are errors. |
| `id` | Tool id: lower-case letters, digits, underscores. |
| `capability` | An existing capability. `phase` is taken from it; if you give one it must match. |
| `binary`, `version_flag` | Used for discovery (`shutil.which`) and the version recorded on findings. |
| `risk` | Drives OPSEC filtering. Defaults to `HIGH` when omitted. |
| `priority` | Lower is preferred when several tools provide a capability. Default 100. |
| `options` | The options the command may use, each `{default, pattern, allow_dash}`. Names must be options the capability already accepts (`LLM_OPTION_KEYS`). |
| `command` | First item is the binary. Items are text, or a list (an optional group, included only when its options are set). |
| `output` | `format`, `file`, `hash_of` and `finding` (see above). |

## Placeholders

`{expr}` or `{expr:filter}`. `expr` is a dotted path (`info.severity`), a quoted literal (`'unknown'`), `$` for the
whole record, or alternatives separated by `|` (first non-empty wins). Filters: `lower`, `upper`, `str`, `int`,
`float`, `list`. Text is parsed once at load time into plain data; there is no code execution.

- In `command`: `{target}`, `{output_file}`, `{options.NAME}`.
- In `output.finding`: any field of the parsed record. `lines` records are `{line}`; `jsonl` and `json` records are the objects.
- A string that is exactly one placeholder keeps the value's type (a list stays a list).

## What the loader enforces

- `target` is the host the engine already scope-checked. A manifest cannot name another target or set scope, approval,
  policy or limits.
- Option values never reach a shell. A value that starts with `-` is refused unless the option sets `allow_dash`
  (so a value cannot become a flag); newlines and NUL are refused; `pattern` is a full-match check.
- Output file paths are created by the adapter in the temp directory and deleted afterwards.

## Not supported yet

- `xml` and `regex` output formats, and multi-command chains (`steps:`). Tools that need them stay Python adapters.
- New capabilities. A manifest implements an existing one.
- Nothing else is missing for pinning: when a capability has several installed tools, the model's prompt lists them and it may add `"use": "<tool id>"` (`docs/extensibility.md`); a workflow step pins with `tool:`. A sample second tool is `redops/tools/examples/assetfinder.yaml`.
