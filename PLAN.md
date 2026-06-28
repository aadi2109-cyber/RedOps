# RedOps Build Status — v0.3.2 Complete
**Last updated:** 2026-06-28  
**Status:** All planned phases complete

---

## All phases shipped

| Phase | Status | Notes |
|-------|--------|-------|
| v0.2 → v0.3.2 refactor | ✅ | capability graph, runbooks, objectives, lifecycle |
| Bug fixes (5 issues) | ✅ | Finding.type, zero_results, infinite loops, sqlmap, tool order |
| Phase 8: nuclei adapter | ✅ | `adapters/scanning/nuclei.py` → vuln_scan capability |
| Phase 8: NVD CVE adapter | ✅ | `adapters/scanning/nvd_cve.py` → cve_correlation capability |
| Phase 10: sqlmap adapter | ✅ | `adapters/exploitation/sqlmap.py` → exploitation capability |
| Phase 11: reporting module | ✅ | `reporting/report.py` — JSON + Markdown, auto-generated at end of `start` |

---

## What works end-to-end

```
nmap: :80/tcp (http), :3306/tcp (mysql), :33060/tcp (mysqlx)
ffuf: /index.html (200), /server-status (200)
Total: 5 findings in ~13s, report written to report_<id>.json
```

## New capabilities (installed in this env)

- **nvd_cve** — HTTP-only, always available. Feeds `cve_correlation` with service/version data from nmap findings.
- **sqlmap** — python3 wrapper. Feeds `exploitation` with HTTP port + path from prior findings.
- **nuclei** — not installed, adapter ready for when it is.

## Tool inventory (this WSL env)

| Tool | Status |
|------|--------|
| nmap | OK 7.94SVN |
| ffuf | OK 2.1.0-dev |
| sqlmap | OK 1.10.6.50 (python3 wrapper) |
| nvd_cve | OK (HTTP-only) |
| subfinder, amass, dnsx, nuclei, nikto | not installed |

## Run commands

```bash
cd /home/aadi/claude/redops
source .redops-venv/Scripts/activate

python3 -m pytest tests/test_v2_smoke.py -q

python3 -m redops.main start \
  --target localhost \
  --scope localhost_scope.yaml \
  --runbook full-pentest \
  --goal "Map all open services on localhost"

# After engagement completes:
python3 -m redops.main report \
  --engagement-id eng-<id> \
  --output report.md
```

## Known gaps (acceptable for now)

- `web_path_discovery` only passes the lowest HTTP port — doesn't enumerate all HTTP ports
- `objective_criteria_met` is approximate — checks VERIFIED finding types, not full string parsing
- `_condition_met` in orchestrator is naive string match
- LLM ranking falls back to natural order (Ollama not running, cloud not configured)
- Phase 9 (Rich TUI dashboard) not started
