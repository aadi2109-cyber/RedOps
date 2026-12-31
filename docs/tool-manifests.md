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

## More output formats: `regex` and `xml`

`output.format` is one of `lines`, `jsonl`, `json`, `regex`, `xml`.

**`regex`** runs `output.pattern` on every non-empty output line. Each named group becomes a field of the record
(`{path}`, `{status}`; a group that did not take part is empty) and `{line}` is the whole line. A line that does not
match, or is longer than 4096 characters, is skipped and counted in a warning; if nothing matches at all the run is
reported as "output unusable", never as a clean zero-finding scan. The pattern needs at least one named group, may be at most
500 characters, and a group that repeats a group that already repeats (`(a+)+`) is refused when the file loads. That
check is a guard against the common mistake, not a proof: a manifest runs a program you chose, so read a pattern as you
would read the program. Example: `redops/tools/examples/gobuster_dir.yaml`.

**`xml`** needs `output.records`: the tag path of one record below the root, such as `host/ports/port` (tag names
and `/` only). Every matching element is one record: its attributes, its text as `text`, and each child under its tag
name (a list when the tag repeats). So `<service name="http"/>` is `{service.name}`. At most 10,000 records are read, and output
that is not valid XML, is larger than 8 MB, or declares entities (`<!ENTITY`, how XML bombs are built) is refused and
reported as unusable. Example: `redops/tools/examples/nmap_xml_ports.yaml`.

## Several commands: `steps` and `files`

Use `steps` instead of `command` when one tool's output feeds the next:

```yaml
binary: subfinder
also_requires: [dnsx]            # other programs the steps run (up to 4); they must be installed or the run reports it
files:
  names: {}                      # a temp file for this run: {files.names}
  seed: {content: "{target}:{options.port|'80'}\n"}   # written before the first step (target and options only)
steps:                           # 1 to 6 steps, run in order
  - command: [subfinder, -d, "{target}", -silent, -o, "{files.names}"]
  - command: [dnsx, -l, "{files.names}", -silent, -a, -resp]
    timeout_seconds: 180         # per step; the manifest's timeout_seconds when left out
output:
  format: regex
  from: names                    # read this file instead of the last command's stdout (default: stdout)
```

- Every step is its own argv list, never a shell. The first item must be `binary` or an `also_requires` program.
- The first step that exits non-zero ends the run and is reported; later steps do not run.
- `files` are created in the temp directory per run and deleted afterwards. `{files.NAME}` works in `command`/`steps`;
  `content` may use `{target}` and `{options.NAME}` (a quoted fallback such as `{options.port|'80'}` works).
- `timeout_seconds` applies to each step. Tool discovery checks only `binary`; a missing `also_requires` program shows up as a failed run.
- Example: `redops/tools/examples/subdomain_resolve.yaml`. A manifest has either `command` or `steps`, never both.

## Not supported yet

- Loops, conditions or branching between steps: use a workflow (`docs/workflows.md`) to chain tools, or a Python adapter for logic.
- Reading an ancestor's fields from an `xml` record (only the record element and what is inside it).
- New capabilities. A manifest implements an existing one.
- Nothing else is missing for pinning: when a capability has several installed tools, the model's prompt lists them and it may add `"use": "<tool id>"` (`docs/extensibility.md`); a workflow step pins with `tool:`. A sample second tool is `redops/tools/examples/assetfinder.yaml`.
