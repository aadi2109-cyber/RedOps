# Handoff package

Every run writes one folder, `<reports_dir>/<engagement-id>/` (default `engagements/`, git-ignored):

| File | For | Contents |
|---|---|---|
| `report.md` | a person picking the work up | what was run, what was found, what was not covered, how to look again |
| `findings.json` | scripts and other tools | the same facts, versioned (`"schema": "redops.findings/1"`) |
| `summary.json` | rebuilding the report later | the run result: status, verdict and reasons, LLM mode, unrun capabilities |

Write it again at any time, from the same stored data:

```bash
redops report --engagement-id eng-1a2b3c4d                     # the folder above
redops report --engagement-id eng-1a2b3c4d --output out/       # a folder of your choice
redops report --engagement-id eng-1a2b3c4d --output notes.md   # one file (.md or .json)
```

In the TUI, page 5 (Findings) shows the same findings and `e` writes the package. The CLI, the TUI and the end
of a run call one function, `redops.reporting.package.export_engagement`, so they cannot disagree. Nothing is
re-run and nothing is sent to a target. The scope, gate decisions, per-tool coverage and the options of each
operation are read back from the audit ledger; the run result comes from `summary.json` (a report rebuilt
without it says the run result was not recorded instead of guessing).

## report.md

1. **Header**: engagement, target, runbook, period, whether the LLM was on, run result (`complete` or
   `INCOMPLETE` with the reasons).
2. **Scope and rules of engagement**: authorized domains, networks and ports, denied ranges, opsec level, who
   confirmed the plan, and each gate decision.
3. **Not covered**: capabilities that never ran and why, failed objectives, incomplete runs, declined gates,
   tools that were not installed. Read this before assuming anything was tested.
4. **Summary**: counts by severity.
5. **Findings to work on**: confirmed ones first, then passive candidates, each labelled "not confirmed". For each:
   location, severity, state, the tool that found it, **how to look again** (capability, target and the options
   the run used, plus the operation id), the evidence record id and sha256, the description and the evidence
   itself (redacted, cut at 1500 characters; the full text is in `findings.json`).
6. **Attack surface**: plain facts (open ports, web paths, forms) as a table per host, not as findings.
7. **Audit** and **What ran**: ledger health and hash-chain result, and one row per tool run.

A finding is "surface" when it is `info` severity, one of `open_port`, `service`, `web_path`, `web_form`,
`web_param`, `subdomain`, `dns_resolution` or `live_host`, and not an unconfirmed candidate. Everything else is
something to work on.

## findings.json

Top level: `schema`, `engagement_id`, `target`, `runbook_id`, `run`, `scope`, `gates`, `not_covered`, `summary`
(counts, `issues`, `confirmed_issues`, `surface_facts`), `coverage`, `audit`, `tool_inventory`, `findings`.
Each finding has `id`, `title`, `severity`, `type`, `group` (`issue` or `surface`), `confirmed`, `target`, `port`,
`path`, `state`, `cvss_score`, `producing_tool`, `capability`, `description`, `evidence`, `recheck`,
`operation_id`, `evidence_id` and `evidence_hash`. Evidence is passed through the redactor before it is written.

## Limits

- "Look again" names what to re-run and with which options. It is not a ready-made command line: the adapters
  build their own, and the report does not guess them.
- Tools do not supply remediation advice, so the report has none.
- Passive candidates are not confirmed by anything in RedOps.
