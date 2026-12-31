"""
options.py — the declared options of a workflow: what may be set, how a value is checked, how a run binds them.

    options:
      ports:    {type: list, of: int, min: 1, max: 65535, max_items: 10, default: [80, 443], description: Web ports}
      severity: {type: string, choices: [medium, high, critical], default: high}
      deep:     {type: bool, default: false}
      label:    {type: string, required: true}

Steps read them as ``{opt.ports}`` in ``with:`` and ``opt.severity`` in conditions. A value comes from the operator
(``--workflow-option NAME=VALUE``) or from the model (``{"workflow": "id", "options": {...}}``); either way it is checked
here, and it then reaches a capability only through ``with:``, which still goes through the capability's own option
validation. Options cannot change scope, approvals, loop ceilings or the target, and a file cannot declare an option
that would be one: ceilings are numbers in the file, and the keys a step may set are the same allowlist as ever.
"""
from __future__ import annotations

import re
from dataclasses import replace
from typing import Any, Callable

from redops.kernel.facts import sanitize_untrusted
from redops.workflows.model import MAX_LIST_ITEMS, MAX_OPTION_TEXT, MAX_OPTIONS, Param, Workflow

_NAME = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_TEXT = re.compile(r"^[\w .,:/@+=-]{1,%d}$" % MAX_OPTION_TEXT)
_TYPES = ("int", "string", "bool", "list")
_COMMON = {"type", "default", "required", "description"}
_KEYS = {"int": _COMMON | {"min", "max"}, "string": _COMMON | {"choices"}, "bool": set(_COMMON),
         "list": _COMMON | {"of", "min", "max", "choices", "max_items"}}
_LIMIT = 1_000_000                       # int bounds: a declared min/max may not exceed this
_TRUE, _FALSE = {"true", "yes", "1", "on"}, {"false", "no", "0", "off"}


class OptionError(ValueError):
    """A declared option or a supplied value is not acceptable. The message says which and why."""


# ── declaring ──────────────────────────────────────────────────────────────

def parse_params(raw: Any, fail: Callable[[str, str], Exception]) -> dict[str, Param]:
    """Turn the file's ``options:`` mapping into Params, or raise ``fail(where, message)``."""
    if raw is None:
        return {}
    if not isinstance(raw, dict) or len(raw) > MAX_OPTIONS:
        raise fail("options", f"is a mapping of at most {MAX_OPTIONS} options")
    out: dict[str, Param] = {}
    for name, spec in raw.items():
        where = f"options.{name}"
        if not isinstance(name, str) or not _NAME.match(name):
            raise fail("options", f"{sanitize_untrusted(str(name), 40)!r} must be lowercase letters, digits and _")
        if not isinstance(spec, dict) or spec.get("type") not in _TYPES:
            raise fail(where, f"needs a type: one of {', '.join(_TYPES)}")
        kind = spec["type"]
        extra = set(spec) - _KEYS[kind]
        if extra:
            raise fail(where, f"unknown keys {sorted(extra)} for a {kind} option (allowed: {sorted(_KEYS[kind])})")
        of = ""
        if kind == "list":
            if spec.get("of") not in ("int", "string"):
                raise fail(where, "a list needs of: int or of: string")
            of = str(spec["of"])
        elif "choices" in spec and kind != "string":
            raise fail(where, "choices only goes with a string option or a string list")
        if kind == "list" and "choices" in spec and of != "string":
            raise fail(where, "choices only goes with a string option or a string list")
        if kind in ("int", "list") and (kind == "int" or of == "int"):
            for key in ("min", "max"):
                v = spec.get(key)
                if v is not None and (isinstance(v, bool) or not isinstance(v, int) or abs(v) > _LIMIT):
                    raise fail(where, f"{key} must be a whole number within +/-{_LIMIT}")
        elif "min" in spec or "max" in spec:
            raise fail(where, "min and max only go with an int option or an int list")
        choices = spec.get("choices") or ()
        if choices and (not isinstance(choices, list) or len(choices) > 20
                        or not all(isinstance(c, str) and _TEXT.match(c) for c in choices)):
            raise fail(where, "choices is a list of up to 20 short texts")
        max_items = spec.get("max_items", 10)
        if kind == "list" and (isinstance(max_items, bool) or not isinstance(max_items, int)
                               or not 1 <= max_items <= MAX_LIST_ITEMS):
            raise fail(where, f"max_items is a whole number from 1 to {MAX_LIST_ITEMS}")
        required = spec.get("required", False)
        if not isinstance(required, bool):
            raise fail(where, "required is true or false")
        desc = spec.get("description", "")
        if not isinstance(desc, str) or len(desc) > 200:
            raise fail(where, "description is text of at most 200 characters")
        param = Param(name=name, type=kind, of=of, default=spec.get("default"), required=required,
                      description=sanitize_untrusted(desc, 200), choices=tuple(choices),
                      min=spec.get("min"), max=spec.get("max"), max_items=max_items if kind == "list" else 10)
        if "default" in spec:
            if required:
                raise fail(where, "an option with a default cannot also be required")
            try:
                coerce(param, spec["default"])
            except OptionError as exc:
                raise fail(where, f"default: {exc}") from exc
        elif not required and kind != "bool":
            raise fail(where, "needs a default, or required: true")
        if kind == "bool" and "default" not in spec and not required:
            param = replace(param, default=False)
        out[name] = param
    return out


# ── checking a value ───────────────────────────────────────────────────────

def _scalar(param: Param, kind: str, value: Any, label: str) -> Any:
    if kind == "int":
        if isinstance(value, bool) or not isinstance(value, int):
            raise OptionError(f"{label} must be a whole number")
        if param.min is not None and value < param.min or param.max is not None and value > param.max:
            lo = "" if param.min is None else f"{param.min} or more"
            hi = "" if param.max is None else f"{param.max} or less"
            raise OptionError(f"{label} must be {' and '.join(x for x in (lo, hi) if x)}")
        return value
    if not isinstance(value, str) or not _TEXT.match(value) or sanitize_untrusted(value, MAX_OPTION_TEXT) != value:
        raise OptionError(f"{label} must be short plain text (letters, digits, space and . , : / @ + = - _)")
    if param.choices and value not in param.choices:
        raise OptionError(f"{label} must be one of {', '.join(param.choices)}")
    return value


def coerce(param: Param, value: Any, *, from_text: bool = False) -> Any:
    """Check ``value`` for ``param`` and return it as the right Python type. ``from_text``: it came from the command
    line, so numbers, booleans and lists are read from text first."""
    label = f"option {param.name!r}"
    if from_text:
        if not isinstance(value, str):
            raise OptionError(f"{label} must be given as text")
        text = value.strip()
        if param.type == "int":
            try:
                value = int(text)
            except ValueError:
                raise OptionError(f"{label} must be a whole number") from None
        elif param.type == "bool":
            low = text.lower()
            if low not in _TRUE | _FALSE:
                raise OptionError(f"{label} must be true or false")
            value = low in _TRUE
        elif param.type == "list":
            value = [part.strip() for part in text.split(",") if part.strip()]
            if param.of == "int":
                try:
                    value = [int(v) for v in value]
                except ValueError:
                    raise OptionError(f"{label} must be a comma-separated list of whole numbers") from None
        else:
            value = text
    if param.type == "bool":
        if not isinstance(value, bool):
            raise OptionError(f"{label} must be true or false")
        return value
    if param.type == "list":
        if not isinstance(value, list) or not value:
            raise OptionError(f"{label} must be a non-empty list")
        if len(value) > param.max_items:
            raise OptionError(f"{label} has {len(value)} items; the limit is {param.max_items}")
        return [_scalar(param, param.of, v, f"{label} item") for v in value]
    return _scalar(param, param.type, value, label)


# ── binding to a run ───────────────────────────────────────────────────────

def bind(wf: Workflow, supplied: dict | None = None, *, from_text: bool = False) -> Workflow:
    """A copy of ``wf`` whose ``values`` are the declared options with ``supplied`` applied and everything checked.
    Raises OptionError for an unknown name, a bad value or a missing required option."""
    supplied = dict(supplied or {})
    unknown = sorted(set(map(str, supplied)) - set(wf.params))
    if unknown:
        known = ", ".join(sorted(wf.params)) or "none"
        raise OptionError(f"unknown option(s) {', '.join(sanitize_untrusted(u, 40) for u in unknown)} "
                          f"(workflow {wf.id} declares: {known})")
    values: dict[str, Any] = {}
    for name, param in wf.params.items():
        if name in supplied:
            values[name] = coerce(param, supplied[name], from_text=from_text)
        elif param.required:
            raise OptionError(f"option {name!r} is required (workflow {wf.id})")
        else:
            values[name] = param.default
    return replace(wf, values=values)


def default_values(params: dict[str, Param]) -> dict[str, Any]:
    """The values a file starts with: each option's default (an option that is required has none until it is bound)."""
    return {n: p.default for n, p in params.items() if not p.required}


def missing(wf: Workflow) -> list[str]:
    """Required options with no value yet."""
    return [n for n, p in wf.params.items() if p.required and n not in wf.values]


def parse_assignments(items: list[str] | None) -> dict[str, str]:
    """``NAME=VALUE`` strings from the command line. A name given twice is an error."""
    out: dict[str, str] = {}
    for item in items or []:
        name, sep, value = item.partition("=")
        if not sep or not name.strip():
            raise OptionError(f"{sanitize_untrusted(item, 60)!r} is not NAME=VALUE")
        if name.strip() in out:
            raise OptionError(f"option {name.strip()!r} is given twice")
        out[name.strip()] = value
    return out


def describe_param(p: Param) -> str:
    """One line: ``ports: list of int, default [80, 443] (Web ports)``."""
    kind = f"list of {p.of}" if p.type == "list" else p.type
    bits = [kind]
    if p.choices:
        bits.append("one of " + "/".join(p.choices))
    if p.min is not None or p.max is not None:
        bits.append(f"{'' if p.min is None else p.min}..{'' if p.max is None else p.max}")
    bits.append("required" if p.required else f"default {p.default}")
    return f"{p.name}: {', '.join(bits)}" + (f" ({p.description})" if p.description else "")
