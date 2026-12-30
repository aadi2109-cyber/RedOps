"""
template.py — the small placeholder language used by tool manifests.

A placeholder is ``{expr}`` or ``{expr:filter:filter}``. ``expr`` is one or more
alternatives separated by ``|``; the first that is not empty wins. An alternative is
a dotted path into the context (``info.severity``, ``options.ports``, ``$`` for the
whole record) or a quoted literal (``'unknown'``). Filters: lower, upper, str, int,
float, list. There is no code execution of any kind: the text is parsed once, at load
time, into plain data, and rendering only reads from the context it is given.

A string that is exactly one placeholder renders to the value's own type (a list stays
a list, ``float`` gives a float); anything else renders to text.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

_TOKEN_RE = re.compile(r"\{([^{}]*)\}")
_PATH_RE = re.compile(r"^(\$|[A-Za-z_][\w-]*(\.[\w-]+)*)$")
_FILTERS = ("lower", "upper", "str", "int", "float", "list")
_MISSING = object()


class TemplateError(ValueError):
    pass


@dataclass(frozen=True)
class _Placeholder:
    alternatives: tuple[tuple[str, str], ...]   # ("path", "a.b") or ("literal", "x")
    filters: tuple[str, ...]


@dataclass(frozen=True)
class Template:
    source: str
    parts: tuple            # str | _Placeholder

    @property
    def placeholders(self) -> list[_Placeholder]:
        return [p for p in self.parts if isinstance(p, _Placeholder)]

    def paths(self) -> list[str]:
        """Every context path this template reads (for load-time checks)."""
        return [value for ph in self.placeholders for kind, value in ph.alternatives if kind == "path"]

    @property
    def whole_token(self) -> bool:
        return len(self.parts) == 1 and isinstance(self.parts[0], _Placeholder)


def compile_template(source: str) -> Template:
    if not isinstance(source, str):
        raise TemplateError(f"template must be text, got {type(source).__name__}")
    parts: list = []
    pos = 0
    for match in _TOKEN_RE.finditer(source):
        if match.start() > pos:
            parts.append(source[pos:match.start()])
        parts.append(_parse_placeholder(match.group(1), source))
        pos = match.end()
    if pos < len(source):
        parts.append(source[pos:])
    rest = _TOKEN_RE.sub("", source)
    if "{" in rest or "}" in rest:
        raise TemplateError(f"unbalanced braces in {source!r}")
    return Template(source, tuple(parts))


def _parse_placeholder(body: str, source: str) -> _Placeholder:
    expr, *filters = body.split(":")
    for name in filters:
        if name not in _FILTERS:
            raise TemplateError(f"unknown filter {name!r} in {source!r} (allowed: {', '.join(_FILTERS)})")
    alternatives = []
    for alt in expr.split("|"):
        alt = alt.strip()
        if len(alt) >= 2 and alt[0] == alt[-1] == "'":
            alternatives.append(("literal", alt[1:-1]))
        elif _PATH_RE.match(alt):
            alternatives.append(("path", alt))
        else:
            raise TemplateError(f"bad expression {alt!r} in {source!r}")
    return _Placeholder(tuple(alternatives), tuple(filters))


def _lookup(context, path: str):
    if path == "$":
        return context.get("$", _MISSING) if isinstance(context, dict) and "$" in context else context
    node = context
    for segment in path.split("."):
        if isinstance(node, dict) and segment in node:
            node = node[segment]
        elif isinstance(node, list) and segment.isdigit() and int(segment) < len(node):
            node = node[int(segment)]
        else:
            return _MISSING
    return node


def _empty(value) -> bool:
    return value is _MISSING or value is None or value == "" or value == [] or value == {}


def _apply(value, name: str):
    if name == "lower":
        return str(value).lower()
    if name == "upper":
        return str(value).upper()
    if name == "str":
        return "" if value is _MISSING or value is None else str(value)
    if name == "int":
        try:
            return int(float(value))
        except (TypeError, ValueError):
            return 0
    if name == "float":
        try:
            return float(value)
        except (TypeError, ValueError):
            return 0.0
    if name == "list":
        if value is _MISSING or value is None:
            return []
        return list(value) if isinstance(value, (list, tuple)) else [value]
    raise TemplateError(f"unknown filter {name!r}")


def _resolve(ph: _Placeholder, context):
    value = _MISSING
    for kind, item in ph.alternatives:
        candidate = item if kind == "literal" else _lookup(context, item)
        if not _empty(candidate):
            value = candidate
            break
    for name in ph.filters:
        # numeric and list filters turn "missing" into their own empty value
        value = _apply(value, name) if value is not _MISSING or name in ("int", "float", "list", "str") else value
    return value


def render(template: Template, context):
    """Render to the value's own type for a whole-token template, else to text."""
    if template.whole_token:
        value = _resolve(template.parts[0], context)
        return "" if value is _MISSING else value
    out = []
    for part in template.parts:
        if isinstance(part, str):
            out.append(part)
            continue
        value = _resolve(part, context)
        if value is _MISSING or value is None:
            out.append("")
        elif isinstance(value, (list, tuple)):
            out.append(",".join(str(v) for v in value))
        else:
            out.append(str(value))
    return "".join(out)
