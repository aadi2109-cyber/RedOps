"""
redaction.py — scrub secrets from anything headed for the audit trail.

Applied recursively, so credentials nested inside option dicts, header maps and
lists are caught, and also to string values, so a secret embedded in a URL or an
``Authorization:`` line does not survive just because its key looked harmless.
"""
from __future__ import annotations

import re
from typing import Any

REDACTED = "[redacted]"

# A key is sensitive if its lower-cased name contains any of these.
SENSITIVE_KEY_PARTS = (
    "api_key", "apikey", "api-key", "token", "password", "passwd", "secret",
    "authorization", "auth_header", "cookie", "credential", "private_key",
    "privatekey", "bearer", "session_id", "sessionid", "access_key", "client_secret",
)

_MAX_DEPTH = 25

_USERINFO = re.compile(r"(?<=://)[^/\s@]+@")
_QUERY_SECRET = re.compile(
    r"(?i)(?P<pre>[?&;\s]|^)(?P<key>(?:[a-z0-9_.-]*(?:api[_-]?key|token|password|passwd|secret|"
    r"session(?:id)?|sid|auth(?:orization)?))=)(?P<val>[^&\s#;]+)"
)
_SCHEME_TOKEN = re.compile(r"(?i)\b(?P<scheme>bearer|basic)\s+(?P<tok>[A-Za-z0-9._~+/=-]{8,})")
_HEADER_LINE = re.compile(
    r"(?i)\b(?P<name>authorization|proxy-authorization|x-api-key|cookie|set-cookie)\s*[:=]\s*[^\r\n]+"
)


def is_sensitive_key(key: Any) -> bool:
    lowered = str(key).lower()
    return any(part in lowered for part in SENSITIVE_KEY_PARTS)


def redact_string(text: str) -> str:
    text = _USERINFO.sub(f"{REDACTED}@", text)
    text = _HEADER_LINE.sub(lambda m: f"{m.group('name')}: {REDACTED}", text)
    text = _SCHEME_TOKEN.sub(lambda m: f"{m.group('scheme')} {REDACTED}", text)
    text = _QUERY_SECRET.sub(lambda m: f"{m.group('pre')}{m.group('key')}{REDACTED}", text)
    return text


def redact(value: Any, _depth: int = 0) -> Any:
    """Return a copy of ``value`` with secrets replaced by ``[redacted]``.

    Dict values under sensitive keys are replaced whole (whatever their type);
    every other string is scrubbed for embedded secrets. Containers are copied,
    never mutated. Anything deeper than ``_MAX_DEPTH`` is replaced rather than
    followed, which also makes self-referencing structures safe.
    """
    if _depth > _MAX_DEPTH:
        return REDACTED
    if isinstance(value, dict):
        return {
            k: (REDACTED if is_sensitive_key(k) else redact(v, _depth + 1))
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple, set, frozenset)):
        return [redact(v, _depth + 1) for v in value]
    if isinstance(value, str):
        return redact_string(value)
    if isinstance(value, bytes):
        return REDACTED
    return value
