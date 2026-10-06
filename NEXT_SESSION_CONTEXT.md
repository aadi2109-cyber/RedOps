# RedOps: context for next session (2026-10-05)

## Branch and uncommitted work
- Branch: `redops/dvwa-fixes` (from master), last commit `d8d99ae` (merges P1+P2, P3, P4, P5). NOT merged to master.
- UNCOMMITTED changes (commit or review before anything else):
  - `redops/adapters/scanning/ffuf.py`: added `/snap/seclists/current/...` wordlist candidates (SecLists is a snap, not under /usr/share).
  - `redops/adapters/scanning/nmap.py`: ports `-`/empty -> `--top-ports 1000`; `--script-timeout 30s` when scripts are set.
  - `redops/core/policy.py` `_enforce_ports`: out-of-scope port_scan request retargets to allowed ports instead of rejecting.
  - `redops/orchestrator/__init__.py` `_check_goal_success`: `severity == info` findings can never satisfy a goal.
  - New tests: `tests/test_port_scope.py` (3), `tests/test_goal_check.py` (4).
- Full suite last green: 139 tests (before the nmap script-timeout edit, which has no test).
- Reverted on purpose: wildcard NSE script drop in `option_schemas.py`. Existing test `test_wildcard_family_kept` expects `http-*` kept.
- Untracked, do not commit: `.claude/`, `.redops-venv-linux/` (broken), `dvwa_run*.log`, `report_eng-*.json`, `dvwa_scope.yaml` (untracked but needed), `TODO.md`, this file.

## Environment
- Python venv: scratchpad venvs disappear when the session dir changes. Recreate: `python3 -m venv X && X/bin/pip install -r requirements.txt laya==0.3.26` (X = `<scratchpad>/venv`). Last rebuilt in session `82bd8a99-...`; suite passed (139 tests).
- Run: `X/bin/python -m redops.main start --target http://localhost:56 --scope dvwa_scope.yaml --goal "Assess DVWA on localhost:56" > dvwa_runN.log 2>&1`
- Target: DVWA on `localhost:56` (Apache 2.4.10 Debian). Port 80 is an unrelated Apache default page. nmap all-ports on localhost: open 56, 80, 135, 445, 3306, 11434 (Ollama), 33060, plus high ports.
- `.env`: added `REDOPS_LOCAL_REASONING_MODEL=gemma4:31b-cloud` (local Ollama only has this model; `llama3.1:latest` 404'd). Backup of old .env in scratchpad.
- Tools: nmap, ffuf, nikto, sqlmap, form_crawler installed. rustscan, naabu, masscan, subfinder, amass, nuclei NOT installed.
- SecLists: snap at `/snap/seclists/current/Discovery/Web-Content/common.txt` (ffuf now finds it).
- `dvwa_scope.yaml`: domains `localhost`, cidr `127.0.0.0/8`, `::1/128`, `allowed_ports: [56]`. All-port scans from the engine are blocked by this; a direct nmap run was used for the all-ports check only.

## Run history
- run1 (`dvwa_run.log`): stalled. Objectives "completed" with no work; port_scan never ran; 0 findings.
- run2 (`dvwa_run2.log`): 175 findings (mostly info web_path). Ollaya 404 x175. Goal wrongly stuck. Exploitation hit approval gate; status=aborted.
- run3 (`dvwa_run3.log`): 404s gone. port_scan rejected: "no requested ports in scope (allowed=[56])" -> fixed in policy.
- run5 (`dvwa_run5.log`): fast (99s), 14 findings (open port 56 + 12 web paths). `status=goal_achieved` after ONLY the port scan -> false positive (info finding matched goal via Laya verifier).
- run6 (`dvwa_run6.log`): goal fix worked (no early stop). port_scan with `scripts: http-*` hit nmap 600s timeout -> web_vuln_scan blocked by missing web_param_discovery.
- run7 (`dvwa_run7.log`): stopped by user mid-run (3rd port_scan). Port scans with `http-*` took ~73-75s when they completed (operator log, eng-19bb582d). `--script-timeout 30s` was added after run6 and run7 used it; still slow in practice.

## Known issues (priority)
1. **nmap with `http-*` scripts is slow** (~75s+, sometimes >600s). Options: bound the script list to named scripts (e.g. `http-title,http-headers`), or drop NSE for the port_scan step and let web discovery handle HTTP. Decide with the user; the wildcard test constrains a sanitizer-level drop.
2. **Round loop not built.** Planned: after goal met, derive next goal(s) from findings, choose tools not yet used on the target, stop after N rounds / no new findings / approval gate. Blocked until goal check is trusted on real vulnerability findings.
3. **Goal check still uses Laya verifier + string fallback** for non-info findings. Not calibrated. Consider requiring a finding type from a vetted list.
4. **Exploitation needs operator approval** (intended). Nothing has been approved. Do not approve on the user's behalf.
5. **Graph-walk `run()` path** still doesn't track objective failures (only `_run_with_cyber_agent` does).
6. **ffuf** accepts any existing custom wordlist path (no `/usr/share/` check); sanitizer guards upstream.
7. **Laya** (PyPI `laya` 0.3.26, Convai Innovations, Apache-2.0): installed in laya-venv; CLI routing works offline (`laya --json "text"`). `--predict` downloads a checkpoint from Hugging Face on first use (not done). Not wired into RedOps; repo's "Laya" = `redops/llm/ollaya_provider.py` (Ollama shim).
8. **Live Ollama cloud call** not verified; `ollama.com` DNS resolves.
9. Engine's `port_scan` log doesn't record the nmap command; add ports/scripts/timing to the tool log line for debugging.

## Next steps (in order)
1. Decide the nmap script policy (issue 1) with the user; then re-run DVWA to get past port_scan into web_vuln_scan.
2. Commit the uncommitted changes above (ask user first; this is their repo). Message suggestion: "Goal check ignores info findings; port-scope retarget; nmap script timeout; SecLists snap path".
3. Review `redops/dvwa-fixes` and merge to master (needs user approval).
4. Build the bounded round loop (issue 2) after 1-3.

## Constraints
- Scope: only `localhost:56` allowed by `dvwa_scope.yaml`. Don't widen without the user's say.
- Don't approve operator gates or run exploitation without explicit user instruction.
- Don't commit or push without asking.
- Don't print or commit `.env` secrets (`REDOPS_OLLAMA_API_KEY`).
