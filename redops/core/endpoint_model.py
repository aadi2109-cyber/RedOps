"""
endpoint_model.py — what the engagement has learned about the target's HTTP API,
built from captured traffic, plus the state that makes traffic analysis incremental.

Continuous traffic analysis reads only requests it has not seen before, so the
knowledge that cross-request checks (IDOR, broken access control) need is kept
here between runs:

* **Endpoint model.** One entry per ``method + host + normalized path``
  (``/users/123`` → ``/users/{id}``). Each entry records its parameters (name,
  location, value shapes such as ``numeric`` or ``url``), which auth contexts
  called it and with what status codes, and per object id which identities got
  which status. Values are never stored: object ids and credentials are kept only
  as short keyed hashes (HMAC with a random per-engagement salt).
* **Identities.** The operator may name identities (``userA``, ``userB``,
  ``admin``) in a JSON file in the capture directory; requests are matched to them
  by credential hash. Without the file every distinct credential is an unlabelled
  identity and the checks report lower confidence.
* **Traffic state.** Per engagement: the Caido cursor, the ids of exchanges already
  analyzed, and the keys of findings already reported, so a restart neither
  reprocesses nor double-reports.

Tables live in the kernel store (persistence migration; see docs/persistence.md).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from redops.core.traffic_analysis import Exchange

# Bounds: the model must stay small whatever the capture holds.
MAX_ENDPOINTS = 5000
MAX_PARAMS_PER_ENDPOINT = 64
MAX_OBJECTS_PER_ENDPOINT = 500
MAX_JSON_FIELDS = 200
MAX_IDENTITY_FILE_BYTES = 256 * 1024
DEFAULT_IDENTITY_FILE = "identities.json"

ANONYMOUS = "anonymous"
ROLE_ADMIN = "admin"
ROLE_USER = "user"
ROLES = (ANONYMOUS, ROLE_USER, ROLE_ADMIN)

_DDL = (
    """
    CREATE TABLE IF NOT EXISTS k_traffic_state (
        engagement_id TEXT PRIMARY KEY,
        salt          TEXT NOT NULL,
        caido_cursor  TEXT NOT NULL DEFAULT '',
        updated_at    TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS k_traffic_seen (
        engagement_id TEXT NOT NULL,
        exchange_id   TEXT NOT NULL,
        PRIMARY KEY (engagement_id, exchange_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS k_traffic_reported (
        engagement_id TEXT NOT NULL,
        finding_key   TEXT NOT NULL,
        reported_at   TEXT NOT NULL,
        PRIMARY KEY (engagement_id, finding_key)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS k_endpoints (
        engagement_id TEXT NOT NULL,
        endpoint_key  TEXT NOT NULL,
        method        TEXT NOT NULL,
        host          TEXT NOT NULL,
        template      TEXT NOT NULL,
        hits          INTEGER NOT NULL DEFAULT 0,
        data          TEXT NOT NULL DEFAULT '{}',
        first_seen    TEXT NOT NULL,
        last_seen     TEXT NOT NULL,
        PRIMARY KEY (engagement_id, endpoint_key)
    )
    """,
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ── value shapes and path normalization ──────────────────────────────────────

_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_NUMERIC = re.compile(r"^\d{1,19}$")
_HEX = re.compile(r"^[0-9a-fA-F]{16,128}$")
_TOKENISH = re.compile(r"^(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9_-]{20,}$")
_EMAIL = re.compile(r"^[^@\s/]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}$")
_HOSTNAME = re.compile(r"^(?=.{4,253}$)([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}\.?(:\d{1,5})?$")
_OBJECT_ID_NAME = re.compile(r"(^id$|_id$|Id$|ID$|^uuid$|^guid$|^uid$|^oid$|^(user|account|order|"
                             r"invoice|doc|document|file|profile|customer|org|team|project|item)(_?id)?$)")
_URL_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]{1,15}):(//)?")


def value_shape(value: str) -> str:
    """A coarse, value-free description of a parameter value."""
    v = (value or "").strip()
    if not v:
        return "empty"
    if v.lower() in ("true", "false"):
        return "boolean"
    if _NUMERIC.match(v):
        return "numeric"
    if _UUID.match(v):
        return "uuid"
    if _URL_SCHEME.match(v) and len(v) > 6:
        return "url"
    if _EMAIL.match(v):
        return "email"
    if is_ip(v):
        return "ip"
    if _HEX.match(v):
        return "hex"
    if _HOSTNAME.match(v):
        return "hostname"
    if _TOKENISH.match(v):
        return "token"
    return "text"


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


_ID_SHAPES = {"numeric", "uuid", "hex", "token"}
_PATH_PLACEHOLDER = {"numeric": "{id}", "uuid": "{uuid}", "hex": "{hex}", "token": "{token}",
                     "email": "{email}"}


def normalize_path(path: str) -> tuple[str, list[tuple[str, str, str]]]:
    """``/users/123/orders/9f…`` → ``/users/{id}/orders/{uuid}``.

    Returns the template and the path object ids as ``(name, shape, value)``, where
    the name is the segment before the id (``users``) or its position.
    """
    segments = [s for s in (path or "/").split("/")]
    out: list[str] = []
    ids: list[tuple[str, str, str]] = []
    for i, seg in enumerate(segments):
        shape = value_shape(seg) if seg else "empty"
        placeholder = _PATH_PLACEHOLDER.get(shape)
        if placeholder and i > 0:
            prev = out[-1] if out and not out[-1].startswith("{") else f"seg{i}"
            ids.append((prev or f"seg{i}", shape, seg))
            out.append(placeholder)
        else:
            out.append(seg)
    template = "/".join(out) or "/"
    return template[:300], ids


# ── parameters ───────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Param:
    location: str  # path | query | form | json | header
    name: str
    value: str     # held in memory only for this exchange; never stored


def _json_fields(obj, prefix: str = "", depth: int = 0, out: list | None = None) -> list[tuple[str, str]]:
    out = [] if out is None else out
    if len(out) >= MAX_JSON_FIELDS or depth > 3:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            name = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                _json_fields(v, name, depth + 1, out)
            elif v is not None:
                out.append((name[:120], v if isinstance(v, str) else json.dumps(v)))
    elif isinstance(obj, list):
        for v in obj[:20]:
            _json_fields(v, f"{prefix}[]", depth + 1, out)
    return out


def request_params(ex: Exchange) -> list[Param]:
    """Query, form and JSON body parameters of a request (bounded)."""
    params = [Param("query", k[:120], v) for k, v in
              parse_qsl(urlsplit(ex.url).query, keep_blank_values=True)[:MAX_PARAMS_PER_ENDPOINT]]
    body = ex.request_body or ""
    ctype = ex.req_header("content-type").lower()
    if body and ("json" in ctype or (not ctype and body.lstrip()[:1] in ("{", "["))):
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = None
        if parsed is not None:
            params += [Param("json", k, v) for k, v in _json_fields(parsed)]
    elif body and ("x-www-form-urlencoded" in ctype or (not ctype and "=" in body and "\n" not in body)):
        params += [Param("form", k[:120], v) for k, v in
                   parse_qsl(body, keep_blank_values=True)[:MAX_PARAMS_PER_ENDPOINT]]
    return params


def leaf_name(name: str) -> str:
    return name.rsplit(".", 1)[-1].replace("[]", "")


def is_object_id_param(p: Param) -> bool:
    shape = value_shape(p.value)
    return bool(_OBJECT_ID_NAME.search(leaf_name(p.name))) and shape in (_ID_SHAPES | {"email"})


# ── auth context and identities ──────────────────────────────────────────────

_SESSION_COOKIE = re.compile(r"(sess|sid|token|auth|jwt|login|remember|connect\.sid)", re.I)
_API_KEY_HEADERS = ("x-api-key", "api-key", "x-auth-token", "x-access-token", "apikey")


def request_credentials(ex: Exchange) -> tuple[str, list[str]]:
    """The kind of credential a request carries and its raw parts (in memory only).

    Kinds: ``bearer``, ``basic``, ``authorization`` (another scheme), ``api_key``,
    ``cookie`` (session-like cookies only), or ``none``.
    """
    auth = ex.req_header("authorization").strip()
    if auth:
        scheme, _, value = auth.partition(" ")
        kind = {"bearer": "bearer", "basic": "basic"}.get(scheme.lower(), "authorization")
        return kind, [value.strip() or auth]
    for name in _API_KEY_HEADERS:
        value = ex.req_header(name).strip()
        if value:
            return "api_key", [f"{name}:{value}"]
    cookies = cookie_pairs(ex.req_header("cookie"))
    session = sorted(f"{k}={v}" for k, v in cookies if _SESSION_COOKIE.search(k) and v)
    if session:
        return "cookie", session
    return "none", []


def cookie_pairs(header: str) -> list[tuple[str, str]]:
    out = []
    for part in (header or "").split(";"):
        name, sep, value = part.strip().partition("=")
        if sep and name:
            out.append((name.strip(), value.strip()))
    return out


@dataclass(frozen=True)
class Identity:
    name: str
    role: str = ROLE_USER
    labelled: bool = True


@dataclass(frozen=True)
class AuthContext:
    kind: str           # none | bearer | basic | authorization | api_key | cookie
    identity: Identity  # who the request is from (anonymous when kind == none)


class IdentityError(ValueError):
    """The identities file is unusable. The message is safe to show the operator."""


@dataclass
class IdentityMap:
    """Maps credential hashes to operator-named identities. Credentials from the
    identity file are hashed on load and the file text is dropped."""

    salt: bytes
    by_hash: dict[str, Identity] = field(default_factory=dict)

    def fingerprint(self, credential: str) -> str:
        return hmac.new(self.salt, credential.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:16]

    def resolve(self, ex: Exchange) -> AuthContext:
        kind, parts = request_credentials(ex)
        if kind == "none":
            return AuthContext("none", Identity(ANONYMOUS, ANONYMOUS, labelled=False))
        hashes = [self.fingerprint(p) for p in parts]
        for h in hashes:
            if h in self.by_hash:
                return AuthContext(kind, self.by_hash[h])
        return AuthContext(kind, Identity(f"cred:{hashes[0]}", ROLE_USER, labelled=False))

    def add(self, identity: Identity, credential: str) -> None:
        self.by_hash[self.fingerprint(credential)] = identity

    @property
    def labelled(self) -> list[Identity]:
        return sorted({i for i in self.by_hash.values()}, key=lambda i: i.name)


def identity_file_path(value: str | None = None) -> Path | None:
    """The identities file: ``REDOPS_TRAFFIC_IDENTITIES`` (or ``identities.json``) in the
    capture directory. Must resolve inside it, like a HAR file. ``None`` when not set and
    the default file does not exist."""
    from redops.core.traffic_sources import capture_dir
    base = capture_dir()
    raw = value if value is not None else os.environ.get("REDOPS_TRAFFIC_IDENTITIES", "").strip()
    explicit = bool(raw)
    path = Path(raw or DEFAULT_IDENTITY_FILE).expanduser()
    path = (path if path.is_absolute() else base / path).resolve()
    if base != path and base not in path.parents:
        raise IdentityError(f"identities file must be inside the capture directory ({base})")
    if path.suffix.lower() != ".json":
        raise IdentityError("identities file must end in .json")
    if not path.is_file():
        if explicit:
            raise IdentityError(f"identities file not found: {path.name}")
        return None
    if path.stat().st_size > MAX_IDENTITY_FILE_BYTES:
        raise IdentityError("identities file is too large")
    return path


_IDENTITY_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
_CRED_KEYS = ("bearer", "basic", "cookie", "api_key", "authorization")


def load_identities(salt: bytes, path: Path | None) -> IdentityMap:
    """Read the operator's identities file. Format::

        {"identities": [
          {"name": "userA", "role": "user",  "bearer": "<token>"},
          {"name": "userB", "role": "user",  "cookie": "sessionid=<value>"},
          {"name": "admin", "role": "admin", "basic": "<user:password base64>"}
        ]}

    ``cookie`` may be a list for several session cookies; ``api_key`` is
    ``"<header-name>:<value>"``. Only hashes are kept.
    """
    ids = IdentityMap(salt)
    if path is None:
        return ids
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise IdentityError(f"identities file is not valid JSON ({type(exc).__name__})") from None
    entries = data.get("identities") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise IdentityError("identities file must hold {\"identities\": [...]}")
    for entry in entries[:50]:
        if not isinstance(entry, dict) or not _IDENTITY_NAME.match(str(entry.get("name", ""))):
            raise IdentityError("each identity needs a name of letters, digits, '_', '.', '-'")
        role = str(entry.get("role", ROLE_USER)).lower()
        if role not in (ROLE_USER, ROLE_ADMIN):
            raise IdentityError(f"identity {entry['name']}: role must be 'user' or 'admin'")
        identity = Identity(str(entry["name"]), role)
        found = False
        for key in _CRED_KEYS:
            value = entry.get(key)
            for cred in (value if isinstance(value, list) else [value]):
                if isinstance(cred, str) and cred.strip():
                    cred = cred.strip()
                    if key == "cookie":
                        name, _, v = cred.partition("=")
                        cred = f"{name.strip()}={v.strip()}"
                    elif key == "api_key":
                        name, _, v = cred.partition(":")
                        cred = f"{name.strip().lower()}:{v.strip()}"
                    ids.add(identity, cred)
                    found = True
        if not found:
            raise IdentityError(f"identity {entry['name']}: no credential "
                                f"({', '.join(_CRED_KEYS)})")
    return ids


# ── the endpoint model ───────────────────────────────────────────────────────

def endpoint_key(method: str, host: str, template: str) -> str:
    return f"{method.upper()} {host.lower()}{template}"


@dataclass
class Endpoint:
    method: str
    host: str
    template: str
    hits: int = 0
    scheme: str = "https"
    first_seen: str = ""
    last_seen: str = ""
    # "location:name" -> {"shapes": [...], "count": n}
    params: dict[str, dict] = field(default_factory=dict)
    # identity name -> {"role", "labelled", "kinds": [...], "status": {"200": n}}
    callers: dict[str, dict] = field(default_factory=dict)
    # object key ("location:name#hash") -> identity name -> {"status": [...], "body": hash, "size": n}
    objects: dict[str, dict] = field(default_factory=dict)
    # request features seen on this endpoint (method override headers, role fields, ...)
    flags: dict[str, list] = field(default_factory=dict)
    dirty: bool = False

    @property
    def key(self) -> str:
        return endpoint_key(self.method, self.host, self.template)

    def to_json(self) -> str:
        return json.dumps({"scheme": self.scheme, "params": self.params, "callers": self.callers,
                           "objects": self.objects, "flags": self.flags}, sort_keys=True)

    @classmethod
    def from_row(cls, row) -> "Endpoint":
        method, host, template, hits, data, first, last = row
        try:
            d = json.loads(data or "{}")
        except ValueError:
            d = {}
        return cls(method, host, template, int(hits or 0), str(d.get("scheme", "https")), first, last,
                   d.get("params", {}), d.get("callers", {}), d.get("objects", {}), d.get("flags", {}))

    @property
    def url(self) -> str:
        """The endpoint as a URL template (what findings report as their target)."""
        return f"{self.scheme}://{self.host}{self.template}"

    def add_flag(self, name: str, value: str) -> None:
        vals = self.flags.setdefault(name, [])
        if value not in vals and len(vals) < 20:
            vals.append(value)


@dataclass
class EndpointModel:
    engagement_id: str
    identities: IdentityMap
    endpoints: dict[str, Endpoint] = field(default_factory=dict)

    def short_hash(self, value: str) -> str:
        return self.identities.fingerprint("v:" + value)[:12]

    def observe(self, ex: Exchange, auth: AuthContext | None = None) -> Endpoint | None:
        """Fold one exchange into the model. Returns its endpoint (None when the model is full)."""
        parts = urlsplit(ex.url)
        template, path_ids = normalize_path(parts.path)
        key = endpoint_key(ex.method, ex.host, template)
        ep = self.endpoints.get(key)
        now = _now()
        if ep is None:
            if len(self.endpoints) >= MAX_ENDPOINTS:
                return None
            ep = self.endpoints[key] = Endpoint(ex.method.upper(), ex.host, template,
                                                scheme=ex.scheme or "https", first_seen=now)
        ep.hits += 1
        ep.last_seen = now
        ep.dirty = True
        auth = auth or self.identities.resolve(ex)
        ident = auth.identity
        caller = ep.callers.setdefault(ident.name, {"role": ident.role, "labelled": ident.labelled,
                                                    "kinds": [], "status": {}})
        if auth.kind not in caller["kinds"]:
            caller["kinds"].append(auth.kind)
        st = str(ex.status or 0)
        caller["status"][st] = caller["status"].get(st, 0) + 1
        if 200 <= ex.status < 300:
            ctype = ex.resp_header("content-type").lower()
            kind = "json" if "json" in ctype else "html" if "html" in ctype else "other"
            kinds = caller.setdefault("ok_types", [])
            if kind not in kinds:
                kinds.append(kind)

        params = request_params(ex)
        for name, shape, _value in path_ids:
            self._param(ep, "path", name, shape)
        for p in params:
            self._param(ep, p.location, p.name, value_shape(p.value))

        body_hash = self.short_hash(ex.response_body) if ex.response_body else ""
        objs = [(f"path:{n}", v) for n, _s, v in path_ids]
        objs += [(f"{p.location}:{p.name}", p.value) for p in params if is_object_id_param(p)]
        for name, value in objs[:8]:
            okey = f"{name}#{self.short_hash(value)}"
            if okey not in ep.objects and len(ep.objects) >= MAX_OBJECTS_PER_ENDPOINT:
                continue
            seen = ep.objects.setdefault(okey, {}).setdefault(ident.name, {"status": [], "body": "", "size": 0})
            if ex.status not in seen["status"] and len(seen["status"]) < 8:
                seen["status"].append(ex.status)
            if 200 <= ex.status < 300:
                seen["body"], seen["size"] = body_hash, len(ex.response_body or "")
        return ep

    @staticmethod
    def _param(ep: Endpoint, location: str, name: str, shape: str) -> None:
        key = f"{location}:{name}"
        entry = ep.params.get(key)
        if entry is None:
            if len(ep.params) >= MAX_PARAMS_PER_ENDPOINT:
                return
            entry = ep.params[key] = {"shapes": [], "count": 0}
        entry["count"] += 1
        if shape not in entry["shapes"] and len(entry["shapes"]) < 8:
            entry["shapes"].append(shape)


# ── persistence of the model and the incremental state ──────────────────────

class TrafficStateStore:
    """Per-engagement traffic state in the kernel store. In-memory stores (tests,
    an engagement without an id) get the same tables via ``CREATE IF NOT EXISTS``."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        for ddl in _DDL:
            self._conn.execute(ddl)

    @classmethod
    def open_default(cls) -> "TrafficStateStore":
        from redops.config import get_settings
        from redops.persistence import KERNEL, MEMORY, store_path
        path = store_path(get_settings(), KERNEL)
        if path != MEMORY:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        return cls(sqlite3.connect(path, isolation_level=None, timeout=30, check_same_thread=False))

    @classmethod
    def in_memory(cls) -> "TrafficStateStore":
        return cls(sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False))

    def close(self) -> None:
        self._conn.close()

    # state
    def salt(self, engagement_id: str) -> bytes:
        row = self._conn.execute("SELECT salt FROM k_traffic_state WHERE engagement_id=?",
                                 (engagement_id,)).fetchone()
        if row:
            return bytes.fromhex(row[0])
        salt = secrets.token_hex(16)
        self._conn.execute("INSERT OR IGNORE INTO k_traffic_state (engagement_id, salt, updated_at) "
                           "VALUES (?,?,?)", (engagement_id, salt, _now()))
        return self.salt(engagement_id)

    def cursor(self, engagement_id: str) -> str:
        row = self._conn.execute("SELECT caido_cursor FROM k_traffic_state WHERE engagement_id=?",
                                 (engagement_id,)).fetchone()
        return row[0] if row else ""

    def seen(self, engagement_id: str, ids: list[str]) -> set[str]:
        out: set[str] = set()
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            marks = ",".join("?" * len(chunk))
            out.update(r[0] for r in self._conn.execute(
                f"SELECT exchange_id FROM k_traffic_seen WHERE engagement_id=? AND exchange_id IN ({marks})",
                (engagement_id, *chunk)))
        return out

    def seen_count(self, engagement_id: str) -> int:
        return int(self._conn.execute("SELECT COUNT(*) FROM k_traffic_seen WHERE engagement_id=?",
                                      (engagement_id,)).fetchone()[0])

    def reported(self, engagement_id: str, keys: list[str]) -> set[str]:
        out: set[str] = set()
        for i in range(0, len(keys), 500):
            chunk = keys[i:i + 500]
            marks = ",".join("?" * len(chunk))
            out.update(r[0] for r in self._conn.execute(
                f"SELECT finding_key FROM k_traffic_reported WHERE engagement_id=? AND finding_key IN ({marks})",
                (engagement_id, *chunk)))
        return out

    def load_model(self, engagement_id: str, identities: IdentityMap) -> EndpointModel:
        model = EndpointModel(engagement_id, identities)
        for row in self._conn.execute(
                "SELECT method, host, template, hits, data, first_seen, last_seen FROM k_endpoints "
                "WHERE engagement_id=?", (engagement_id,)):
            ep = Endpoint.from_row(row)
            model.endpoints[ep.key] = ep
        return model

    def commit(self, engagement_id: str, *, model: EndpointModel | None, seen: list[str],
               cursor: str | None, reported: list[str]) -> None:
        """Save one run's results in a single transaction: the model's changed
        endpoints, the exchanges analyzed, the cursor and the findings reported."""
        now = _now()
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            if model is not None:
                for ep in model.endpoints.values():
                    if not ep.dirty:
                        continue
                    self._conn.execute(
                        "INSERT INTO k_endpoints (engagement_id, endpoint_key, method, host, template, "
                        "hits, data, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?) "
                        "ON CONFLICT(engagement_id, endpoint_key) DO UPDATE SET hits=excluded.hits, "
                        "data=excluded.data, last_seen=excluded.last_seen",
                        (engagement_id, ep.key, ep.method, ep.host, ep.template, ep.hits,
                         ep.to_json(), ep.first_seen or now, ep.last_seen or now))
                    ep.dirty = False
            self._conn.executemany(
                "INSERT OR IGNORE INTO k_traffic_seen (engagement_id, exchange_id) VALUES (?,?)",
                [(engagement_id, i) for i in seen])
            self._conn.executemany(
                "INSERT OR IGNORE INTO k_traffic_reported (engagement_id, finding_key, reported_at) "
                "VALUES (?,?,?)", [(engagement_id, k, now) for k in reported])
            if cursor is not None:
                self._conn.execute("UPDATE k_traffic_state SET caido_cursor=?, updated_at=? "
                                   "WHERE engagement_id=?", (cursor, now, engagement_id))
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def delete_engagement(self, engagement_id: str) -> None:
        for table in ("k_traffic_state", "k_traffic_seen", "k_traffic_reported", "k_endpoints"):
            self._conn.execute(f"DELETE FROM {table} WHERE engagement_id=?", (engagement_id,))


def exchange_id(ex: Exchange) -> str:
    """Stable id of an exchange: the proxy's request id when it has one (Caido), else a
    hash of what was captured (HAR), so re-importing the same file is not re-analyzed."""
    if ex.source_id:
        return f"id:{ex.source_id}"
    h = hashlib.sha256()
    headers = "\n".join(f"{k}:{v}" for k, v in ex.request_headers)
    for part in (ex.method, ex.url, str(ex.status), headers, ex.request_body[:4096],
                 ex.response_body[:4096]):
        h.update(part.encode("utf-8", "replace"))
        h.update(b"\0")
    return "h:" + h.hexdigest()[:32]


def b64url_json(segment: str) -> dict | None:
    """Decode one JWT segment (header or payload). None when it is not JSON."""
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        value = json.loads(raw)
    except (ValueError, TypeError):
        return None
    return value if isinstance(value, dict) else None
