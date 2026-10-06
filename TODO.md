# TODO (next session)

## State
- Integration branch `redops/dvwa-fixes` (from master): merges P1+P2, P3, P4, P5. 132 tests pass. NOT merged to master.
- Source branches: `worktree-agent-aca11a5c86e3b8e06`, `-aba8b2ccd5a6b4463`, `-aec9533f9250d4579`, `-ac95ed51300161ca5`.
- DVWA target: `http://localhost:56` (scope: `dvwa_scope.yaml`). Latest run: `dvwa_run2.log`, report `report_eng-04204faf.json`. 175 findings, status=aborted at exploitation (operator approval gate).
- Untracked, do not commit: `.claude/`, `.redops-venv-linux/` (broken, no pip), `dvwa_run*.log`.
- Scratch venv (outside repo): `/tmp/claude-1000/-home-aadi-claude-redops/87beb53a-8d78-46ba-811d-6c968708885d/scratchpad/venv`.

## Open issues
1. **Local LLM 404** (P0): `REDOPS_LOCAL_REASONING_MODEL` defaults to `llama3.1:latest`, not installed. Local Ollama only has `gemma4:31b-cloud`. Result: 175x `Ollaya decision failed: 404`. Fix: set model in `.env` or `ollama pull`.
2. **No wordlist** (P1): ffuf finds no SecLists; uses small built-in list. Install SecLists or set path.
3. **Graph-walk `run()` path** still doesn't track objective failures (only `_run_with_cyber_agent` does). Unchanged by P1+P2.
4. **ffuf adapter** accepts any existing custom wordlist path (no `/usr/share/` check). Sanitizer guards upstream.
5. **Live Ollama cloud call** not verified; only DNS resolves (`ollama.com` -> 34.36.133.15).
6. **Exploitation** blocked by operator approval gate (intended). Needs explicit approval to test that path.

## Laya decision engine (PyPI `laya` 0.3.26, Convai Innovations, Apache-2.0)
- Install was INCOMPLETE (stopped by user). Venv: scratch venv above.
- Next: finish `pip install laya==0.3.26`, check import + CLI, check if model weights are needed (HF: convaiinnovations/laya), run a tiny decision test.
- Not wired into RedOps. Repo's current "Laya" = `redops/llm/ollaya_provider.py` (Ollama shim).

## Next steps
- [ ] Decide: fix `.env` local model (P0) and re-run DVWA
- [ ] Install SecLists (P1)
- [ ] Finish laya install and verify
- [ ] Review and merge `redops/dvwa-fixes` to master (user approval)
- [ ] Fix item 3 (graph-walk status)
