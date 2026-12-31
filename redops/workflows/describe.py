"""describe.py — a plain-text outline of a workflow: what it can run, in what order, under which conditions.

Used by ``redops workflow validate`` and, later, by the approval screen for a workflow the model proposes.
"""
from __future__ import annotations

from redops.workflows.options import describe_param
from redops.workflows.model import Agent, Foreach, Node, Repeat, Step, Workflow


def describe(wf: Workflow) -> str:
    lines = [f"WORKFLOW {wf.id}: {wf.name}"]
    if wf.description:
        lines.append(f"  {wf.description}")
    lines.append(f"  most capability runs it can cause: {wf.max_runs}")
    if wf.params:
        lines.append("  options (set with --workflow-option NAME=VALUE, or by the model):")
        lines += [f"    {describe_param(p)}" for p in wf.params.values()]
    lines.extend(_nodes(wf.steps, 1))
    return "\n".join(lines)


def _nodes(nodes: list[Node], depth: int) -> list[str]:
    out: list[str] = []
    pad = "  " * depth
    for n in nodes:
        cond = f"  [when {n.when_text}]" if n.when is not None else ""
        if isinstance(n, Step):
            tool = f" via {n.tool}" if n.tool else ""
            opts = f"  with {n.options}" if n.options else ""
            out.append(f"{pad}- {n.id}: {n.capability}{tool}{opts}{cond}")
            out += _branch("then", n.then, depth)
            out += _branch("on failure", n.on_failure, depth)
        elif isinstance(n, Agent):
            notes = f", notes: {', '.join(n.knowledge)}" if n.knowledge else ""
            out.append(f"{pad}- {n.id}: MODEL AGENT for {n.objective!r} using {', '.join(n.capabilities)}"
                       f" (at most {n.max_iterations} replies, {n.max_tool_calls} runs{notes}){cond}")
            out += _branch("then", n.then, depth)
            out += _branch("on failure", n.on_failure, depth)
        elif isinstance(n, Foreach):
            out.append(f"{pad}- {n.id}: for each {n.var} in {n.query_text} (at most {n.max_items}){cond}")
            out += _nodes(n.body, depth + 1)
        elif isinstance(n, Repeat):
            vals = f", values {n.values}" if n.values else ""
            out.append(f"{pad}- {n.id}: repeat until {n.until_text} (at most {n.max_rounds} rounds{vals}){cond}")
            out += _nodes(n.body, depth + 1)
        out += _branch("else", n.otherwise, depth)
    return out


def _branch(label: str, nodes: list[Node], depth: int) -> list[str]:
    if not nodes:
        return []
    return [f"{'  ' * (depth + 1)}{label}:"] + _nodes(nodes, depth + 2)
