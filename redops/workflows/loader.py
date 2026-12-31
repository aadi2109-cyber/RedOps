"""
loader.py — read a workflow file, validate everything, return a ``Workflow`` or raise.

Nothing is left for run time to discover: conditions are parsed, capability and tool names are
checked, option names are checked against the capability's allowlist, loops must declare their
ceilings, and the most capability runs the file can cause is computed and capped.

    id: web-recon
    info: {name: Web recon, description: Find web hosts, then probe what answers}
    steps:
      - id: ports
        capability: port_scan
        with: {ports: [80, 443]}
        then:
          - capability: http_probe
            when: "any(type='open_port', port=[80, 443, 8080])"
            then:
              - foreach: "findings(type='web_host')"
                as: host
                max_items: 20
                do:
                  - capability: web_path_discovery
                    with: {ports: ["{host.port}"]}
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

import yaml

from redops.workflows import expr
from redops.workflows.options import default_values, parse_params
from redops.workflows.model import (
    AGENT_ITERATIONS_CAP, AGENT_MAX_CAPABILITIES, AGENT_MAX_KNOWLEDGE, AGENT_TEXT_LIMIT, AGENT_TOOL_CALLS_CAP,
    MAX_DEPTH, MAX_FILE_BYTES, MAX_ITEMS_CAP, MAX_NODES, MAX_ROUNDS_CAP, MAX_TOTAL_RUNS,
    Agent, Foreach, Node, Repeat, Step, Workflow, walk,
)

_ID = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\}")
_COMMON = {"id", "when", "else"}
_STEP_KEYS = _COMMON | {"capability", "tool", "with", "then", "on_failure"}
_AGENT_KEYS = _COMMON | {"agent", "done_when", "capabilities", "knowledge", "max_iterations", "max_tool_calls",
                         "then", "on_failure"}
_FOREACH_KEYS = _COMMON | {"foreach", "as", "max_items", "do"}
_REPEAT_KEYS = _COMMON | {"repeat_until", "max_rounds", "values", "do"}
_TOP_KEYS = {"id", "info", "options", "steps"}


class WorkflowError(ValueError):
    """The file is not a valid workflow. The message names the file and the node."""


def load_file(path: str | Path, *, check_tools: bool = True) -> Workflow:
    p = Path(path).expanduser()
    try:
        size = p.stat().st_size
    except OSError as exc:
        raise WorkflowError(f"{p}: cannot read the file ({exc.strerror or exc})") from exc
    if size > MAX_FILE_BYTES:
        raise WorkflowError(f"{p}: the file is {size} bytes; workflows are limited to {MAX_FILE_BYTES}")
    return load_text(p.read_text(encoding="utf-8"), source=str(p), check_tools=check_tools)


def load_text(text: str, *, source: str = "<workflow>", check_tools: bool = True) -> Workflow:
    if len(text.encode("utf-8")) > MAX_FILE_BYTES:
        raise WorkflowError(f"{source}: workflows are limited to {MAX_FILE_BYTES} bytes")
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise WorkflowError(f"{source}: not valid YAML: {exc}") from exc
    wf = _Loader(source, check_tools).workflow(data)
    wf.sha256 = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return wf


class _Loader:
    def __init__(self, source: str, check_tools: bool) -> None:
        self.source = source
        self.check_tools = check_tools
        self.count = 0
        self.ids: set[str] = set()
        self.params: dict = {}

    def fail(self, where: str, msg: str) -> WorkflowError:
        return WorkflowError(f"{self.source}: {where}: {msg}")

    # top level ----------------------------------------------------------
    def workflow(self, data: Any) -> Workflow:
        if not isinstance(data, dict):
            raise self.fail("file", "a workflow is a mapping with id, info and steps")
        extra = set(data) - _TOP_KEYS
        if extra:
            raise self.fail("file", f"unknown keys {sorted(extra)} (allowed: {sorted(_TOP_KEYS)})")
        wid = data.get("id")
        if not isinstance(wid, str) or not _ID.match(wid):
            raise self.fail("id", "needs a lowercase id such as web-recon (letters, digits, - and _)")
        info = data.get("info") or {}
        if not isinstance(info, dict) or set(info) - {"name", "description"}:
            raise self.fail("info", "may only hold name and description")
        self.params = parse_params(data.get("options"), self.fail)
        steps = data.get("steps")
        if not isinstance(steps, list) or not steps:
            raise self.fail("steps", "needs a non-empty list")
        nodes = self.nodes(steps, "steps", scope=frozenset({"steps", "opt"}), depth=1)
        self.check_step_refs(nodes)
        runs = _bound(nodes)
        if runs > MAX_TOTAL_RUNS:
            raise self.fail("file", f"could cause up to {runs} capability runs; the limit is {MAX_TOTAL_RUNS}")
        return Workflow(wid, str(info.get("name") or wid), str(info.get("description") or ""), nodes, runs,
                        self.source, params=self.params, values=default_values(self.params))

    def check_step_refs(self, nodes: list[Node]) -> None:
        """``steps.<id>`` in a condition must name a capability step of this file."""
        step_ids = {n.id for n in walk(nodes) if isinstance(n, (Step, Agent))}
        for n in walk(nodes):
            trees = [t for t in (n.when, getattr(n, "until", None)) if t is not None]
            for tree in trees:
                for path in expr.ref_paths(tree):
                    if path[0] == "opt" and (len(path) != 2 or path[1] not in self.params):
                        raise self.fail(f"{n.id}", f"{'.'.join(path)}: use opt.<name> with a declared option "
                                                   f"(declared: {sorted(self.params) or 'none'})")
                    if path[0] == "steps" and (len(path) < 3 or path[1] not in step_ids
                                               or path[2] not in ("ok", "status", "findings", "ran")):
                        raise self.fail(f"{n.id}", f"{'.'.join(path)}: use steps.<step id>.ok, .status, .findings "
                                                   f"or .ran (step ids: {sorted(step_ids)})")

    # nodes --------------------------------------------------------------
    def nodes(self, raw: Any, where: str, scope: frozenset, depth: int) -> list[Node]:
        if depth > MAX_DEPTH:
            raise self.fail(where, f"nested deeper than {MAX_DEPTH} levels")
        if not isinstance(raw, list) or not raw:
            raise self.fail(where, "needs a non-empty list of steps")
        return [self.node(item, f"{where}[{i + 1}]", scope, depth) for i, item in enumerate(raw)]

    def node(self, raw: Any, where: str, scope: frozenset, depth: int) -> Node:
        if not isinstance(raw, dict):
            raise self.fail(where, "each entry is a mapping")
        self.count += 1
        if self.count > MAX_NODES:
            raise self.fail(where, f"more than {MAX_NODES} steps in one file")
        kinds = [k for k in ("capability", "agent", "foreach", "repeat_until") if k in raw]
        if len(kinds) != 1:
            raise self.fail(where, "needs exactly one of capability, agent, foreach or repeat_until")
        kind = kinds[0]
        allowed = {"capability": _STEP_KEYS, "agent": _AGENT_KEYS, "foreach": _FOREACH_KEYS,
                   "repeat_until": _REPEAT_KEYS}[kind]
        extra = set(raw) - allowed
        if extra:
            raise self.fail(where, f"unknown keys {sorted(extra)} for a {kind} entry (allowed: {sorted(allowed)})")
        nid = raw.get("id") or f"{kind.replace('_until', '').replace('capability', 'step')}-{self.count}"
        if not isinstance(nid, str) or not _ID.match(nid):
            raise self.fail(where, f"id {nid!r} must be lowercase letters, digits, - and _")
        if nid in self.ids:
            raise self.fail(where, f"id {nid!r} is used twice")
        self.ids.add(nid)
        label = f"{where} ({nid})"
        when, when_text = self.condition(raw.get("when"), label + " when", scope) if "when" in raw else (None, "")
        otherwise = self.nodes(raw["else"], label + " else", scope, depth + 1) if "else" in raw else []
        common = dict(id=nid, when=when, when_text=when_text, otherwise=otherwise)
        if kind == "capability":
            return self.step(raw, label, scope, depth, common)
        if kind == "agent":
            return self.agent(raw, label, scope, depth, common)
        if kind == "foreach":
            return self.foreach(raw, label, scope, depth, common)
        return self.repeat(raw, label, scope, depth, common)

    def condition(self, text: Any, where: str, scope: frozenset):
        if not isinstance(text, str):
            raise self.fail(where, "a condition is a string")
        try:
            tree = expr.parse(text)
        except expr.ExprError as exc:
            raise self.fail(where, str(exc)) from exc
        unknown = expr.refs(tree) - scope
        if unknown:
            raise self.fail(where, f"{sorted(unknown)} is not defined here (available: {sorted(scope)})")
        return tree, text

    def step(self, raw: dict, label: str, scope: frozenset, depth: int, common: dict) -> Step:
        from redops.core.capability_registry import CAPABILITY_REGISTRY
        from redops.core.task_contract import LLM_OPTION_KEYS, is_authority_key

        cap = raw["capability"]
        if not isinstance(cap, str) or cap not in CAPABILITY_REGISTRY:
            raise self.fail(label, f"unknown capability {cap!r}")
        tool = raw.get("tool") or ""
        if tool:
            self.check_tool(label, cap, tool)
        options = raw.get("with") or {}
        if not isinstance(options, dict):
            raise self.fail(label + " with", "options are a mapping")
        allowed = LLM_OPTION_KEYS.get(cap, frozenset())
        for key in options:
            if key not in allowed:
                why = ("it would set scope, approval or limit state, which a workflow cannot"
                       if is_authority_key(str(key)) else f"allowed for {cap}: {sorted(allowed) or 'none'}")
                raise self.fail(label + " with", f"option {key!r} is not allowed ({why})")
        self.check_placeholders(options, label + " with", scope)
        then = self.nodes(raw["then"], label + " then", scope, depth + 1) if "then" in raw else []
        failure = self.nodes(raw["on_failure"], label + " on_failure", scope, depth + 1) if "on_failure" in raw else []
        # a later node may read what this one produced
        return Step(**common, capability=cap, tool=tool, options=options, then=then, on_failure=failure)

    def agent(self, raw: dict, label: str, scope: frozenset, depth: int, common: dict) -> Agent:
        """A narrow agent: literal objective text, 1 to 6 capabilities the model may name, optional notes, ceilings."""
        from redops.core.cyber_agent import _TOOL_LIST
        from redops.kernel.facts import sanitize_untrusted

        pickable = [t["tool"] for t in _TOOL_LIST]
        objective = self.text(raw.get("agent"), "agent", label)
        done_when = self.text(raw["done_when"], "done_when", label) if "done_when" in raw else ""
        caps = raw.get("capabilities")
        if not isinstance(caps, list) or not 1 <= len(caps) <= AGENT_MAX_CAPABILITIES \
                or not all(isinstance(c, str) for c in caps):
            raise self.fail(label, f"capabilities is required: a list of 1 to {AGENT_MAX_CAPABILITIES} names")
        for c in caps:
            if c not in pickable:
                raise self.fail(label, f"capability {sanitize_untrusted(c, 60)!r} cannot be given to an agent "
                                       f"(allowed: {', '.join(pickable)})")
        if len(set(caps)) != len(caps):
            raise self.fail(label, "capabilities lists a name twice")
        packs = raw.get("knowledge") or []
        if not isinstance(packs, list) or len(packs) > AGENT_MAX_KNOWLEDGE \
                or not all(isinstance(p, str) and _ID.match(p) for p in packs):
            raise self.fail(label, f"knowledge is a list of at most {AGENT_MAX_KNOWLEDGE} pack names")
        if packs and self.check_tools:
            from redops.knowledge import packs as knowledge
            try:
                knowledge.select_names(packs)
            except knowledge.KnowledgeError as exc:
                raise self.fail(label, str(exc)) from exc
        iterations = self.ceiling(raw, "max_iterations", AGENT_ITERATIONS_CAP, label)
        calls = self.ceiling(raw, "max_tool_calls", AGENT_TOOL_CALLS_CAP, label)
        then = self.nodes(raw["then"], label + " then", scope, depth + 1) if "then" in raw else []
        failure = self.nodes(raw["on_failure"], label + " on_failure", scope, depth + 1) if "on_failure" in raw else []
        return Agent(**common, objective=objective, done_when=done_when, capabilities=list(caps),
                     knowledge=list(packs), max_iterations=iterations, max_tool_calls=calls,
                     then=then, on_failure=failure)

    def text(self, value: Any, key: str, label: str) -> str:
        """Literal text for the model's prompt: a plain string, no placeholders, within the length limit."""
        from redops.kernel.facts import sanitize_untrusted

        if not isinstance(value, str) or not value.strip():
            raise self.fail(label, f"{key} needs text")
        if len(value) > AGENT_TEXT_LIMIT:
            raise self.fail(label, f"{key} is {len(value)} characters; the limit is {AGENT_TEXT_LIMIT}")
        if _PLACEHOLDER.search(value):
            raise self.fail(label, f"{key} is literal text: {{placeholders}} are not filled in for an agent")
        return sanitize_untrusted(value, AGENT_TEXT_LIMIT)

    def check_tool(self, label: str, cap: str, tool: Any) -> None:
        if not isinstance(tool, str):
            raise self.fail(label, "tool is a tool id")
        if not self.check_tools:
            return
        from redops.core.plugin_registry import PluginRegistry
        import redops.adapters.registry  # noqa: F401  (registers the adapters)
        meta = PluginRegistry.get_instance().get_metadata(tool)
        if meta is None:
            raise self.fail(label, f"unknown tool {tool!r}")
        if cap not in meta.capabilities:
            raise self.fail(label, f"tool {tool!r} does not provide {cap} (it provides {meta.capabilities})")

    def check_placeholders(self, value: Any, where: str, scope: frozenset) -> None:
        if isinstance(value, str):
            for m in _PLACEHOLDER.finditer(value):
                parts = m.group(1).split(".")
                root = parts[0]
                if root == "opt" and "opt" in scope:
                    if len(parts) != 2 or parts[1] not in self.params:
                        raise self.fail(where, f"{{{m.group(1)}}}: use {{opt.<name>}} with a declared option "
                                               f"(declared: {sorted(self.params) or 'none'})")
                    continue
                if root not in scope or root == "steps":
                    raise self.fail(where, f"{{{m.group(1)}}}: {root!r} is not a loop variable here "
                                           f"(available: {sorted(scope - {'steps'}) or 'none'})")
        elif isinstance(value, list):
            for v in value:
                self.check_placeholders(v, where, scope)
        elif isinstance(value, dict):
            for v in value.values():
                self.check_placeholders(v, where, scope)

    def ceiling(self, raw: dict, key: str, cap: int, label: str) -> int:
        value = raw.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise self.fail(label, f"{key} is required: a whole number from 1 to {cap}")
        if value > cap:
            raise self.fail(label, f"{key} is {value}; the limit is {cap}")
        return value

    def foreach(self, raw: dict, label: str, scope: frozenset, depth: int, common: dict) -> Foreach:
        query, text = self.condition(raw["foreach"], label + " foreach", scope)
        if not (isinstance(query, expr.Call) and query.func == "findings"):
            raise self.fail(label + " foreach", "must be a findings(...) call, for example findings(type='web_host')")
        var = raw.get("as", "item")
        if not isinstance(var, str) or not re.match(r"^[a-z][a-z0-9_]*$", var) or var in ("steps", "round", "opt"):
            raise self.fail(label, "as: needs a lowercase variable name other than steps, round or opt")
        maxi = self.ceiling(raw, "max_items", MAX_ITEMS_CAP, label)
        body = self.nodes(raw.get("do"), label + " do", scope | {var}, depth + 1)
        return Foreach(**common, query=query, query_text=text, var=var, max_items=maxi, body=body)

    def repeat(self, raw: dict, label: str, scope: frozenset, depth: int, common: dict) -> Repeat:
        until, text = self.condition(raw["repeat_until"], label + " repeat_until", scope)
        rounds = self.ceiling(raw, "max_rounds", MAX_ROUNDS_CAP, label)
        values = raw.get("values") or []
        if not isinstance(values, list) or len(values) > MAX_ROUNDS_CAP:
            raise self.fail(label, f"values is a list of at most {MAX_ROUNDS_CAP} items")
        body = self.nodes(raw.get("do"), label + " do", scope | {"round"}, depth + 1)
        return Repeat(**common, until=until, until_text=text, max_rounds=rounds, values=values, body=body)


def _bound(nodes: list[Node]) -> int:
    """The most capability runs these nodes can cause: every branch counted, loops at their ceilings."""
    total = 0
    for n in nodes:
        if isinstance(n, Step):
            total += 1 + _bound(n.then) + _bound(n.on_failure)
        elif isinstance(n, Agent):
            total += n.max_tool_calls + _bound(n.then) + _bound(n.on_failure)
        elif isinstance(n, Foreach):
            total += n.max_items * _bound(n.body)
        else:
            total += n.max_rounds * _bound(n.body)  # type: ignore[attr-defined]
        total += _bound(n.otherwise)
    return total


__all__ = ["WorkflowError", "load_file", "load_text", "walk"]
