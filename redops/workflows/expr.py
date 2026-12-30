"""
expr.py — the condition language of workflow files. Parsed once, never ``eval``'d.

    count(type='web_path', status=200) > 0 and not any(type='vulnerability', severity=['high', 'critical'])
    steps.ports.ok and port in values(field='port', type='open_port')

Values: numbers, 'strings', true/false, [lists], names (``form.target``, ``steps.scan.status``).
Operators: == != < <= > >= ~ (contains, case-insensitive) in, and, or, not, ( ).
Functions (the only ones): findings(...), count(...), any(...), values(field=..., ...), where the
arguments are finding filters: type, severity, state, target, port, path, tool, title, contains.
A filter value that is a list matches any of its items.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Protocol

MAX_EXPR_LENGTH = 500
MAX_DEPTH = 20
FILTER_KEYS = frozenset({"type", "severity", "state", "target", "port", "path", "tool", "title", "contains"})
FUNCTIONS = frozenset({"findings", "count", "any", "values"})


class ExprError(ValueError):
    """A condition that does not parse, names something it may not, or cannot be evaluated."""


# ── tokens ─────────────────────────────────────────────────────────────────

_TOKEN = re.compile(r"""
    \s*(?:
      (?P<num>\d+(?:\.\d+)?)
     |(?P<str>'[^'\\]*'|"[^"\\]*")
     |(?P<name>[A-Za-z_][A-Za-z0-9_]*)
     |(?P<op>==|!=|>=|<=|>|<|~|\(|\)|\[|\]|,|\.|=)
    )""", re.X)
_KEYWORDS = {"and", "or", "not", "in", "true", "false"}


@dataclass(frozen=True)
class Token:
    kind: str     # num | str | name | kw | op | end
    value: Any
    pos: int


def tokenize(text: str) -> list[Token]:
    if len(text) > MAX_EXPR_LENGTH:
        raise ExprError(f"expression is longer than {MAX_EXPR_LENGTH} characters")
    out: list[Token] = []
    pos = 0
    while pos < len(text):
        if text[pos:].strip() == "":
            break
        m = _TOKEN.match(text, pos)
        if not m or m.end() == pos:
            raise ExprError(f"unexpected character {text[pos:].lstrip()[:1]!r} at position {pos}")
        pos = m.end()
        if m.group("num") is not None:
            raw = m.group("num")
            out.append(Token("num", float(raw) if "." in raw else int(raw), m.start("num")))
        elif m.group("str") is not None:
            out.append(Token("str", m.group("str")[1:-1], m.start("str")))
        elif m.group("name") is not None:
            word = m.group("name")
            out.append(Token("kw" if word in _KEYWORDS else "name", word, m.start("name")))
        else:
            out.append(Token("op", m.group("op"), m.start("op")))
    out.append(Token("end", None, len(text)))
    return out


# ── syntax tree ────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Lit:
    value: Any


@dataclass(frozen=True)
class ListLit:
    items: tuple


@dataclass(frozen=True)
class Ref:
    path: tuple[str, ...]          # ("form", "target")


@dataclass(frozen=True)
class Call:
    func: str
    kwargs: tuple[tuple[str, Any], ...]


@dataclass(frozen=True)
class Not:
    operand: Any


@dataclass(frozen=True)
class BoolOp:
    op: str                        # and | or
    left: Any
    right: Any


@dataclass(frozen=True)
class Compare:
    op: str
    left: Any
    right: Any


class _Parser:
    def __init__(self, text: str) -> None:
        self.tokens = tokenize(text)
        self.i = 0
        self.depth = 0

    def peek(self) -> Token:
        return self.tokens[self.i]

    def take(self) -> Token:
        t = self.tokens[self.i]
        self.i += 1
        return t

    def is_op(self, value: str) -> bool:
        t = self.peek()
        return t.kind == "op" and t.value == value

    def is_kw(self, value: str) -> bool:
        t = self.peek()
        return t.kind == "kw" and t.value == value

    def expect_op(self, value: str) -> None:
        t = self.take()
        if not (t.kind == "op" and t.value == value):
            raise ExprError(f"expected {value!r} at position {t.pos}")

    def parse(self):
        node = self.or_()
        if self.peek().kind != "end":
            raise ExprError(f"unexpected {self.peek().value!r} at position {self.peek().pos}")
        return node

    def nested(self, fn):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise ExprError("expression is nested too deeply")
        try:
            return fn()
        finally:
            self.depth -= 1

    def or_(self):
        node = self.and_()
        while self.is_kw("or"):
            self.take()
            node = BoolOp("or", node, self.and_())
        return node

    def and_(self):
        node = self.not_()
        while self.is_kw("and"):
            self.take()
            node = BoolOp("and", node, self.not_())
        return node

    def not_(self):
        if self.is_kw("not"):
            self.take()
            return Not(self.nested(self.not_))
        return self.compare()

    def compare(self):
        left = self.atom()
        t = self.peek()
        if t.kind == "op" and t.value in ("==", "!=", "<", "<=", ">", ">=", "~"):
            self.take()
            return Compare(t.value, left, self.atom())
        if t.kind == "kw" and t.value == "in":
            self.take()
            return Compare("in", left, self.atom())
        return left

    def atom(self):
        t = self.take()
        if t.kind in ("num", "str"):
            return Lit(t.value)
        if t.kind == "kw" and t.value in ("true", "false"):
            return Lit(t.value == "true")
        if t.kind == "op" and t.value == "(":
            node = self.nested(self.or_)
            self.expect_op(")")
            return node
        if t.kind == "op" and t.value == "[":
            items = []
            while not self.is_op("]"):
                items.append(self.nested(self.atom))
                if self.is_op(","):
                    self.take()
                elif not self.is_op("]"):
                    raise ExprError(f"expected ',' or ']' at position {self.peek().pos}")
            self.take()
            return ListLit(tuple(items))
        if t.kind == "name":
            if self.is_op("("):
                return self.call(t)
            path = [t.value]
            while self.is_op("."):
                self.take()
                part = self.take()
                if part.kind != "name":
                    raise ExprError(f"expected a name after '.' at position {part.pos}")
                path.append(part.value)
            return Ref(tuple(path))
        raise ExprError(f"unexpected {t.value!r} at position {t.pos}" if t.kind != "end"
                        else "the expression ends too early")

    def call(self, name_tok: Token):
        name = name_tok.value
        if name not in FUNCTIONS:
            raise ExprError(f"unknown function {name!r} (allowed: {', '.join(sorted(FUNCTIONS))})")
        self.expect_op("(")
        kwargs: list[tuple[str, Any]] = []
        while not self.is_op(")"):
            key = self.take()
            if key.kind != "name":
                raise ExprError(f"{name}() takes name=value arguments (position {key.pos})")
            self.expect_op("=")
            kwargs.append((key.value, self.nested(self.atom)))
            if self.is_op(","):
                self.take()
            elif not self.is_op(")"):
                raise ExprError(f"expected ',' or ')' at position {self.peek().pos}")
        self.take()
        allowed = FILTER_KEYS | ({"field"} if name == "values" else set())
        for arg, _ in kwargs:
            if arg not in allowed:
                raise ExprError(f"{name}() has no argument {arg!r} (allowed: {', '.join(sorted(allowed))})")
        if len({k for k, _ in kwargs}) != len(kwargs):
            raise ExprError(f"{name}() repeats an argument")
        if name == "values" and not any(k == "field" for k, _ in kwargs):
            raise ExprError("values() needs field=...")
        return Call(name, tuple(kwargs))


def parse(text: str):
    """Parse a condition into a syntax tree, or raise ExprError."""
    if not isinstance(text, str) or not text.strip():
        raise ExprError("the expression is empty")
    return _Parser(text).parse()


def refs(node) -> set[str]:
    """Root names an expression reads (``form`` in ``form.target``), for load-time checking."""
    if isinstance(node, Ref):
        return {node.path[0]}
    if isinstance(node, (Lit,)):
        return set()
    if isinstance(node, ListLit):
        return set().union(*(refs(i) for i in node.items)) if node.items else set()
    if isinstance(node, Call):
        return set().union(*(refs(v) for _, v in node.kwargs)) if node.kwargs else set()
    if isinstance(node, Not):
        return refs(node.operand)
    if isinstance(node, (BoolOp, Compare)):
        return refs(node.left) | refs(node.right)
    return set()


def ref_paths(node) -> set[tuple[str, ...]]:
    """Every full name an expression reads, for checking ``steps.<id>`` at load time."""
    if isinstance(node, Ref):
        return {node.path}
    if isinstance(node, ListLit):
        return set().union(*(ref_paths(i) for i in node.items)) if node.items else set()
    if isinstance(node, Call):
        return set().union(*(ref_paths(v) for _, v in node.kwargs)) if node.kwargs else set()
    if isinstance(node, Not):
        return ref_paths(node.operand)
    if isinstance(node, (BoolOp, Compare)):
        return ref_paths(node.left) | ref_paths(node.right)
    return set()


# ── evaluation ─────────────────────────────────────────────────────────────

class FindingsView(Protocol):
    def query(self, **filters) -> list[dict]: ...


@dataclass
class Env:
    findings: FindingsView
    names: dict[str, Any]


def _resolve(ref: Ref, env: Env):
    if ref.path[0] not in env.names:
        raise ExprError(f"{ref.path[0]!r} is not defined here")
    value: Any = env.names[ref.path[0]]
    for part in ref.path[1:]:
        if part.startswith("_") or not isinstance(value, dict) or part not in value:
            raise ExprError(f"{'.'.join(ref.path)} does not exist")
        value = value[part]
    return value


def lookup(path: tuple[str, ...], names: dict[str, Any]):
    """Value of a dotted name (``host.port``) in ``names``; ExprError when it is not there."""
    return _resolve(Ref(path), Env(None, names))  # type: ignore[arg-type]


def evaluate(node, env: Env):
    if isinstance(node, Lit):
        return node.value
    if isinstance(node, ListLit):
        return [evaluate(i, env) for i in node.items]
    if isinstance(node, Ref):
        return _resolve(node, env)
    if isinstance(node, Not):
        return not _truth(evaluate(node.operand, env))
    if isinstance(node, BoolOp):
        left = _truth(evaluate(node.left, env))
        if node.op == "and":
            return left and _truth(evaluate(node.right, env))
        return left or _truth(evaluate(node.right, env))
    if isinstance(node, Call):
        filters = {k: evaluate(v, env) for k, v in node.kwargs}
        field = filters.pop("field", None)
        rows = env.findings.query(**filters)
        if node.func == "findings":
            return rows
        if node.func == "count":
            return len(rows)
        if node.func == "any":
            return bool(rows)
        return [r.get(field) for r in rows if r.get(field) is not None]
    if isinstance(node, Compare):
        return _compare(node.op, evaluate(node.left, env), evaluate(node.right, env))
    raise ExprError(f"cannot evaluate {node!r}")


def _truth(value) -> bool:
    return bool(value)


def _compare(op: str, a, b):
    if op == "in":
        if isinstance(b, (list, tuple)):
            return any(_equal(a, x) for x in b)
        if isinstance(b, str) and isinstance(a, str):
            return a.lower() in b.lower()
        raise ExprError("'in' needs a list or a string on the right")
    if op == "~":
        return str(b).lower() in str(a).lower()
    if op == "==":
        return _equal(a, b)
    if op == "!=":
        return not _equal(a, b)
    try:
        return {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]
    except TypeError:
        raise ExprError(f"cannot compare {type(a).__name__} {op} {type(b).__name__}") from None


def _equal(a, b) -> bool:
    if isinstance(a, str) and isinstance(b, str):
        return a.lower() == b.lower()
    return a == b
