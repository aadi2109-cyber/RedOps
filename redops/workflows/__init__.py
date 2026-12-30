"""Workflows: operator-written YAML files that chain capabilities with conditions and loops.

A workflow file is data. The logic is a small fixed engine (expr.py parses conditions, loader.py
validates the file, runner.py walks it). Every step runs through ``TaskExecutor`` and so through
the ExecutionEngine: scope checks, OPSEC, approval gates, the audit ledger and LoopGuard apply to
every iteration, and nothing in a workflow file can set scope, approvals or limits.
"""
