"""
traffic_sources.py — where captured HTTP traffic comes from.

Two sources produce the same ``Exchange`` list for ``traffic_analysis``:

* ``load_har``    — a HAR file (Caido, Burp, ZAP, mitmproxy and browsers export it),
                    read only from the operator's capture directory.
* ``CaidoSource`` — a running Caido instance (``caido-cli``), read through its
                    GraphQL API. Read-only: it runs one ``requests`` query.

Both are operator-configured. The LLM never chooses a path, URL or token (see
docs/traffic-analyzer.md); the Caido token comes from the environment, is sent
only as an Authorization header, and is never logged or put in a finding.
"""
from __future__ import annotations

import base64
import gzip
import io
import ipaddress
import json
import os
import re
import urllib.error
import urllib.request
import zlib
from pathlib import Path
from urllib.parse import urlsplit

from redops.core.traffic_analysis import MAX_BODY_CHARS, Exchange, Headers

MAX_HAR_BYTES = 50 * 1024 * 1024
DEFAULT_CAPTURE_DIR = "./captures"
CAIDO_PAGE_SIZE = 100
CAIDO_MAX_PAGES = 50  # 5,000 requests per run
CAIDO_ASSET_PAGE_SIZE = 25  # full bodies: keep each GraphQL page well under the 64 MB read cap
_HOST_RE = re.compile(r"^[A-Za-z0-9.-]+$")


class TrafficSourceError(Exception):
    """The capture could not be read. The message is safe to show the operator."""


# ── HAR ──────────────────────────────────────────────────────────────────────

def capture_dir() -> Path:
    return Path(os.environ.get("REDOPS_CAPTURE_DIR", DEFAULT_CAPTURE_DIR)).resolve()


def resolve_har_path(value: str) -> Path:
    """Return ``value`` as a real .har/.json file inside the capture directory, or raise."""
    base = capture_dir()
    path = Path(str(value)).expanduser()
    path = (path if path.is_absolute() else base / path).resolve()  # resolves symlinks too
    if base != path and base not in path.parents:
        raise TrafficSourceError(f"capture file must be inside the capture directory ({base})")
    if path.suffix.lower() not in (".har", ".json"):
        raise TrafficSourceError("capture file must end in .har or .json")
    if not path.is_file():
        raise TrafficSourceError(f"capture file not found: {path.name}")
    if path.stat().st_size > MAX_HAR_BYTES:
        raise TrafficSourceError(f"capture file is larger than {MAX_HAR_BYTES // (1024 * 1024)} MB")
    return path


def _har_headers(items) -> Headers:
    out: Headers = []
    for h in items or []:
        if isinstance(h, dict) and isinstance(h.get("name"), str):
            out.append((h["name"], str(h.get("value", ""))))
    return out


def _har_text(content: dict, limit: int = MAX_BODY_CHARS) -> str:
    text = content.get("text") or ""
    if content.get("encoding") == "base64":
        try:
            text = base64.b64decode(text).decode("utf-8", errors="replace")
        except ValueError:
            return ""
    return str(text)[:limit]


def parse_har(data: dict, *, body_limit: int = MAX_BODY_CHARS) -> list[Exchange]:
    try:
        entries = data["log"]["entries"]
    except (KeyError, TypeError):
        raise TrafficSourceError("not a HAR file (missing log.entries)") from None
    out: list[Exchange] = []
    for entry in entries if isinstance(entries, list) else []:
        try:
            req, resp = entry["request"], entry.get("response") or {}
            out.append(Exchange(
                method=str(req.get("method", "GET")).upper(),
                url=str(req["url"]),
                status=int(resp.get("status") or 0),
                request_headers=_har_headers(req.get("headers")),
                response_headers=_har_headers(resp.get("headers")),
                request_body=str((req.get("postData") or {}).get("text") or "")[:MAX_BODY_CHARS],
                response_body=_har_text(resp.get("content") or {}, body_limit),
            ))
        except (KeyError, TypeError, ValueError):
            continue  # one malformed entry must not discard the capture
    return out


def load_har(value: str, *, body_limit: int = MAX_BODY_CHARS) -> list[Exchange]:
    path = resolve_har_path(value)
    try:
        return parse_har(json.loads(path.read_text(encoding="utf-8", errors="replace")),
                         body_limit=body_limit)
    except json.JSONDecodeError as exc:
        raise TrafficSourceError(f"capture file is not valid JSON: {exc.msg}") from None


# ── raw HTTP messages (Caido stores them as base64 bytes) ────────────────────

def _split_message(raw: bytes) -> tuple[str, Headers, bytes]:
    head, _, body = raw.partition(b"\r\n\r\n")
    if not _:
        head, _, body = raw.partition(b"\n\n")
    lines = head.decode("iso-8859-1").splitlines()
    headers: Headers = []
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers.append((name.strip(), value.strip()))
    return (lines[0] if lines else ""), headers, body


def _dechunk(body: bytes) -> bytes:
    out, rest = b"", body
    while rest:
        size_line, _, rest = rest.partition(b"\r\n")
        try:
            size = int(size_line.split(b";")[0].strip() or b"0", 16)
        except ValueError:
            return body
        if size == 0:
            break
        out, rest = out + rest[:size], rest[size + 2:]
    return out


def _decode_body(headers: Headers, body: bytes, limit: int = MAX_BODY_CHARS) -> str:
    lower = {k.lower(): v.lower() for k, v in headers}
    if "chunked" in lower.get("transfer-encoding", ""):
        body = _dechunk(body)
    try:
        enc = lower.get("content-encoding", "")
        if "gzip" in enc:
            body = gzip.GzipFile(fileobj=io.BytesIO(body)).read(limit)
        elif "deflate" in enc:
            body = zlib.decompressobj().decompress(body, limit)
    except (OSError, EOFError, zlib.error):
        return ""  # undecodable (e.g. brotli): skip rather than analyze garbage
    return body[:limit].decode("utf-8", errors="replace")


def exchange_from_caido(node: dict, *, body_limit: int = MAX_BODY_CHARS) -> Exchange:
    scheme = "https" if node.get("isTls") else "http"
    port = node.get("port")
    default = 443 if scheme == "https" else 80
    netloc = node["host"] if not port or int(port) == default else f"{node['host']}:{port}"
    query = f"?{node['query']}" if node.get("query") else ""
    _, req_headers, req_body = _split_message(base64.b64decode(node.get("raw") or ""))
    resp = node.get("response") or {}
    resp_headers: Headers = []
    resp_body = ""
    if resp.get("raw"):
        _, resp_headers, body = _split_message(base64.b64decode(resp["raw"]))
        resp_body = _decode_body(resp_headers, body, body_limit)
    return Exchange(
        method=str(node.get("method", "GET")).upper(),
        url=f"{scheme}://{netloc}{node.get('path', '/')}{query}",
        status=int(resp.get("statusCode") or 0),
        request_headers=req_headers, response_headers=resp_headers,
        request_body=req_body[:MAX_BODY_CHARS].decode("utf-8", errors="replace"),
        response_body=resp_body,
    )


# ── Caido ────────────────────────────────────────────────────────────────────

_REQUESTS_QUERY = """
query RedopsRequests($first: Int, $after: String, $filter: HTTPQLInput) {
  requests(first: $first, after: $after, filter: $filter) {
    pageInfo { hasNextPage endCursor }
    edges { node { id method host port path query isTls raw response { statusCode raw } } }
  }
}
"""


class CaidoSource:
    """Reads captured requests from a Caido instance (``caido-cli``) over GraphQL."""

    def __init__(self, base_url: str, token: str, timeout: float = 15.0) -> None:
        self._endpoint = self._check_url(base_url)
        self._token = token
        self._timeout = timeout

    @classmethod
    def from_env(cls) -> "CaidoSource | None":
        url = os.environ.get("REDOPS_CAIDO_URL", "").strip()
        if not url:
            return None
        token = os.environ.get("REDOPS_CAIDO_TOKEN", "").strip()
        if not token:
            raise TrafficSourceError("REDOPS_CAIDO_URL is set but REDOPS_CAIDO_TOKEN is not")
        return cls(url, token)

    @staticmethod
    def _check_url(url: str) -> str:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
            raise TrafficSourceError("REDOPS_CAIDO_URL must be a plain http(s) URL without credentials")
        host = parts.hostname
        try:
            loopback = host == "localhost" or ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = False
        if not loopback and os.environ.get("REDOPS_CAIDO_ALLOW_REMOTE") != "1":
            raise TrafficSourceError(
                "REDOPS_CAIDO_URL must point at this machine; set REDOPS_CAIDO_ALLOW_REMOTE=1 "
                "to use a remote Caido instance")
        return f"{parts.scheme}://{parts.netloc}/graphql"

    def _post(self, payload: dict) -> dict:
        req = urllib.request.Request(
            self._endpoint, data=json.dumps(payload).encode(), method="POST",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self._token}"})
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                return json.loads(resp.read(64 * 1024 * 1024))
        except urllib.error.HTTPError as exc:
            hint = " (token rejected or expired)" if exc.code in (401, 403) else ""
            raise TrafficSourceError(f"Caido returned HTTP {exc.code}{hint}") from None
        except (OSError, ValueError) as exc:
            raise TrafficSourceError(f"could not read from Caido: {type(exc).__name__}") from None

    def fetch(self, target_host: str, *, max_pages: int = CAIDO_MAX_PAGES) -> list[Exchange]:
        """Requests whose host contains ``target_host`` (HTTPQL ``req.host.cont``)."""
        return self.fetch_since(target_host, None, max_pages=max_pages)[0]

    def fetch_since(self, target_host: str, cursor: str | None, *,
                    max_pages: int = CAIDO_MAX_PAGES) -> tuple[list[Exchange], str | None]:
        """Requests for ``target_host`` after ``cursor`` (Caido's connection cursor), and
        the cursor to resume from next time (unchanged when nothing new arrived).

        Each exchange carries Caido's request id as ``source_id`` so the caller can
        also skip requests it has already analyzed if a cursor is not honoured.
        """
        if not _HOST_RE.match(target_host or ""):
            raise TrafficSourceError("target host contains characters that are not allowed in a filter")
        out: list[Exchange] = []
        after = cursor or None
        for _ in range(max_pages):
            body = self._post({"query": _REQUESTS_QUERY, "variables": {
                "first": CAIDO_PAGE_SIZE, "after": after,
                "filter": f'req.host.cont:"{target_host}"'}})
            if body.get("errors"):
                msg = str(body["errors"][0].get("message", "GraphQL error"))[:160]
                raise TrafficSourceError(f"Caido GraphQL error: {msg}")
            conn = ((body.get("data") or {}).get("requests")) or {}
            for edge in conn.get("edges") or []:
                try:
                    exchange = exchange_from_caido(edge["node"])
                except (KeyError, TypeError, ValueError):
                    continue
                exchange.source_id = str(edge["node"].get("id") or "")[:64]
                out.append(exchange)
            page = conn.get("pageInfo") or {}
            after = page.get("endCursor") or after
            if not page.get("hasNextPage"):
                break
        return out, after

    def fetch_assets(self, target_host: str, *, keep, body_limit: int,
                     max_pages: int = CAIDO_MAX_PAGES) -> list[Exchange]:
        """Like ``fetch``, but keeps only exchanges for which ``keep(exchange)`` is
        true, with response bodies up to ``body_limit`` bytes instead of 256 KB.

        Used by the asset store (``asset_analyzer``) to get whole JS, CSS and HTML
        files. Smaller pages than ``fetch`` because each one now carries full bodies.
        """
        if not _HOST_RE.match(target_host or ""):
            raise TrafficSourceError("target host contains characters that are not allowed in a filter")
        out: list[Exchange] = []
        after = None
        for _ in range(max_pages * (CAIDO_PAGE_SIZE // CAIDO_ASSET_PAGE_SIZE)):
            body = self._post({"query": _REQUESTS_QUERY, "variables": {
                "first": CAIDO_ASSET_PAGE_SIZE, "after": after,
                "filter": f'req.host.cont:"{target_host}"'}})
            if body.get("errors"):
                msg = str(body["errors"][0].get("message", "GraphQL error"))[:160]
                raise TrafficSourceError(f"Caido GraphQL error: {msg}")
            conn = ((body.get("data") or {}).get("requests")) or {}
            for edge in conn.get("edges") or []:
                try:
                    exchange = exchange_from_caido(edge["node"], body_limit=body_limit)
                except (KeyError, TypeError, ValueError):
                    continue
                if keep(exchange):
                    out.append(exchange)
            page = conn.get("pageInfo") or {}
            if not page.get("hasNextPage"):
                break
            after = page.get("endCursor")
        return out
