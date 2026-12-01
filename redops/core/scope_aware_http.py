"""
scope_aware_http.py — the one HTTP client for engagement traffic.

PolicyEngine/ScopeGate authorize a *task* before it runs (ADR-0001). That
decision covers the task's target, but an HTTP adapter then sends many requests
of its own: to URLs taken from task options, to form actions found in pages, and
to wherever a server redirects it. This client re-applies the same ScopeGate to
every one of those requests at send time, so a task that was in scope cannot
drift out of scope one request later. It is not a second policy system: it holds
no rules of its own and asks the engagement's ScopeGate for every decision.

For each request, before any byte is sent, it:
  1. parses the URL and rejects anything but plain http/https with a valid host
     and port (no userinfo, no malformed ports);
  2. asks ScopeGate whether the host and the *effective* port (explicit, or the
     scheme default) are in scope;
  3. resolves the host and rejects it if any resolved address is in a denied
     range, or is a non-public address (loopback, private, link-local, ...) that
     no authorized CIDR range covers. Resolution failure rejects (fail closed);
  4. connects to the address it just validated, so a second DNS answer cannot
     redirect the connection (DNS rebinding);
  5. never follows redirects on its own: each Location is put through steps 1-4
     before it is followed.

Every allow/reject decision is recorded with credentials and query values
redacted. Adapters run in worker threads, so the client only *records*
decisions; ExecutionEngine publishes them on its own thread once the adapter
returns (see ``drain_decisions``).
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable
from urllib.parse import SplitResult, parse_qsl, urlencode, urljoin, urlsplit

from redops.core.scope_gate import ScopeGate, ScopeViolation, effective_port
from redops.core.supervision import CancelToken

ALLOWED_SCHEMES = frozenset({"http", "https"})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
DEFAULT_MAX_BODY_BYTES = 1024 * 1024

Resolver = Callable[[str, int], Iterable[str]]


# Protocol-level failures (bad status line, truncated body, ...). Re-exported so
# adapters can catch them without importing http.client themselves.
HttpProtocolError = http.client.HTTPException


class DestinationRejected(ScopeViolation):
    """A request was refused before it was sent because its destination is out of scope."""


@dataclass(frozen=True)
class Destination:
    url: str
    scheme: str
    host: str
    port: int
    address: str  # the validated IP the connection will use
    host_header: str
    path: str  # path + query, as sent on the request line


@dataclass
class HttpResponse:
    status: int
    headers: dict[str, str]  # lower-cased names; repeated headers joined with ", "
    body: bytes
    url: str  # final URL after any followed redirects
    history: list[str] = field(default_factory=list)  # URLs that redirected

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def text(self, encoding: str = "utf-8") -> str:
        return self.body.decode(encoding, errors="replace")


def redact_url(url: str) -> str:
    """Strip userinfo and replace query values, keeping parameter names for the audit trail."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        try:
            port = parts.port
        except ValueError:
            port = None
        netloc = f"{host}:{port}" if port is not None else host
        query = urlencode([(k, "[redacted]") for k, _ in parse_qsl(parts.query, keep_blank_values=True)])
        return SplitResult(parts.scheme, netloc, parts.path, query, "").geturl()
    except Exception:
        return "[unparseable url]"


def _default_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [info[4][0] for info in infos]


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Connects to a pre-validated address while sending the original Host header."""

    def __init__(self, host: str, port: int, address: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._address = address

    def connect(self) -> None:
        self.sock = socket.create_connection((self._address, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """As above, with TLS SNI and certificate checks against the original hostname."""

    def __init__(self, host: str, port: int, address: str, timeout: float, context: ssl.SSLContext) -> None:
        super().__init__(host, port, timeout=timeout, context=context)
        self._address = address
        self._ssl_context = context

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._ssl_context.wrap_socket(sock, server_hostname=self.host)


def _unverified_context() -> ssl.SSLContext:
    # Pentest targets routinely present self-signed or mismatched certificates,
    # and the previous urllib-based adapters did not verify either. Scope is
    # enforced on the address we connect to, not on the certificate.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


class ScopedHttpClient:
    """HTTP client that authorizes every request and redirect against a ScopeGate."""

    def __init__(
        self,
        scope_gate: ScopeGate,
        *,
        resolver: Resolver | None = None,
        connection_factory: Callable[[Destination, float], http.client.HTTPConnection] | None = None,
        ssl_context: ssl.SSLContext | None = None,
        user_agent: str = "redops/1.0",
        cancel_token: CancelToken | None = None,
    ) -> None:
        if scope_gate is None:
            raise ValueError("ScopedHttpClient requires the engagement's ScopeGate")
        self._gate = scope_gate
        self._resolver = resolver or _default_resolver
        self._connection_factory = connection_factory or self._connect
        self._ssl_context = ssl_context or _unverified_context()
        self._user_agent = user_agent
        # Shared with the adapter by ExecutionEngine; checked before every request,
        # redirect hop and body chunk so a cancelled task stops sending traffic.
        self.cancel_token = cancel_token
        self._decisions: list[dict] = []
        self._lock = threading.Lock()

    # ── audit trail ──────────────────────────────────────────────────────────

    def drain_decisions(self) -> list[dict]:
        """Return and clear the recorded allow/reject decisions."""
        with self._lock:
            out, self._decisions = self._decisions, []
        return out

    def _record(self, decision: str, method: str, url: str, reason: str = "", **extra) -> None:
        entry = {"decision": decision, "method": method, "url": redact_url(url)}
        if reason:
            entry["reason"] = reason
        entry.update(extra)
        with self._lock:
            self._decisions.append(entry)

    # ── authorization ────────────────────────────────────────────────────────

    def authorize(self, url: str, method: str = "GET") -> Destination:
        """Validate ``url`` against scope and return where to connect, or raise DestinationRejected."""
        try:
            dest = self._authorize(url)
        except DestinationRejected as exc:
            self._record("rejected", method, url, str(exc))
            raise
        self._record("allowed", method, url, host=dest.host, port=dest.port, address=dest.address)
        return dest

    def _authorize(self, url: str) -> Destination:
        if not isinstance(url, str) or not url.strip():
            raise DestinationRejected("Empty URL.")
        if any(c in url for c in "\r\n\t\x00"):
            raise DestinationRejected("URL contains control characters.")
        try:
            parts = urlsplit(url.strip())
            explicit_port = parts.port
        except ValueError:
            raise DestinationRejected("URL has a malformed port or host.") from None
        scheme = parts.scheme.lower()
        if scheme not in ALLOWED_SCHEMES:
            raise DestinationRejected(f"Scheme {scheme or '(none)'!r} is not allowed.")
        if parts.username is not None or parts.password is not None or "@" in parts.netloc:
            raise DestinationRejected("URLs with embedded credentials are not allowed.")
        raw_host = parts.hostname
        if not raw_host:
            raise DestinationRejected("URL has no host.")
        if "%" in raw_host:
            raise DestinationRejected("Percent-encoded or zone-scoped hosts are not allowed.")
        try:
            host = raw_host.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            raise DestinationRejected("URL host is not a valid hostname.") from None
        if not host:
            raise DestinationRejected("URL has no host.")
        port = effective_port(scheme, explicit_port)
        if port is None or not 0 < port < 65536:
            raise DestinationRejected(f"Port {port} is not valid.")

        literal = self._ip_literal(host)
        try:
            self._gate.check(str(literal) if literal is not None else host, port=port, emit=False)
        except DestinationRejected:
            raise
        except ScopeViolation as exc:
            raise DestinationRejected(str(exc)) from None

        address = str(literal) if literal is not None else self._resolve_checked(host, port)
        if literal is not None:
            self._check_address(literal, host)

        host_header = f"[{host}]" if literal is not None and literal.version == 6 else host
        if explicit_port is not None:
            host_header = f"{host_header}:{explicit_port}"
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"
        return Destination(
            url=url.strip(), scheme=scheme, host=host, port=port, address=address,
            host_header=host_header, path=path,
        )

    @staticmethod
    def _ip_literal(host: str):
        try:
            return ipaddress.ip_address(host)
        except ValueError:
            return None

    def _resolve_checked(self, host: str, port: int) -> str:
        try:
            raw = list(self._resolver(host, port))
        except (OSError, UnicodeError) as exc:
            raise DestinationRejected(f"Could not resolve {host}: {exc}") from None
        addresses = []
        for item in raw:
            try:
                addresses.append(ipaddress.ip_address(str(item).split("%", 1)[0]))
            except ValueError:
                raise DestinationRejected(f"{host} resolved to an unparseable address.") from None
        if not addresses:
            raise DestinationRejected(f"{host} did not resolve to any address.")
        # Every answer must pass, not just the first: otherwise the result depends
        # on which address the OS happens to try.
        for addr in addresses:
            self._check_address(addr, host)
        return str(addresses[0])

    def _check_address(self, addr, host: str) -> None:
        candidates = [addr]
        mapped = getattr(addr, "ipv4_mapped", None)
        if mapped is not None:
            candidates.append(mapped)
        for cand in candidates:
            if self._gate.is_denied_address(cand):
                raise DestinationRejected(f"{host} resolves to {cand}, which is in a denied range.")
        if any(self._gate.is_allowed_network(c) for c in candidates):
            return
        if not all(c.is_global for c in candidates):
            raise DestinationRejected(
                f"{host} resolves to non-public address {addr}, which no authorized range covers."
            )

    # ── sending ──────────────────────────────────────────────────────────────

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 10.0,
        follow_redirects: bool = False,
        max_redirects: int = 5,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        total_timeout: float = 60.0,
    ) -> HttpResponse:
        """Send one request (and, if asked, follow redirects), authorizing each hop first.

        Raises DestinationRejected if any hop is out of scope; nothing is sent to
        that hop. Network errors propagate as OSError/http.client exceptions.
        """
        method = method.upper()
        history: list[str] = []
        current = url
        deadline = time.monotonic() + total_timeout
        while True:
            self._checkpoint(deadline)
            dest = self.authorize(current, method)
            resp = self._send(
                dest, method, headers or {}, body,
                max(0.1, min(timeout, deadline - time.monotonic())), max_body_bytes, deadline,
            )
            location = resp.header("location")
            if not (follow_redirects and resp.status in REDIRECT_STATUSES and location):
                resp.history = history
                return resp
            if len(history) >= max_redirects:
                raise DestinationRejected(f"More than {max_redirects} redirects.")
            history.append(current)
            current = urljoin(current, location)
            if resp.status == 303 or (resp.status in (301, 302) and method == "POST"):
                method, body = "GET", None

    def get(self, url: str, **kwargs) -> HttpResponse:
        return self.request("GET", url, **kwargs)

    def _checkpoint(self, deadline: float) -> None:
        """Stop before sending anything if the task was cancelled or time is up."""
        if self.cancel_token is not None:
            self.cancel_token.raise_if_stopped()
        if time.monotonic() >= deadline:
            raise TimeoutError("HTTP request exceeded its total time budget")

    def _read_body(self, raw, max_bytes: int, deadline: float) -> bytes:
        # Read in chunks so a server that trickles bytes can neither outlast the
        # total budget nor hold a cancelled task open.
        chunks, size = [], 0
        while size < max_bytes:
            self._checkpoint(deadline)
            # read1 returns whatever is available instead of waiting to fill the
            # buffer, so the deadline/cancel checks above run between chunks.
            chunk = raw.read1(min(8192, max_bytes - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        return b"".join(chunks)

    def _send(self, dest: Destination, method: str, headers: dict, body, timeout: float,
              max_body_bytes: int, deadline: float) -> HttpResponse:
        conn = self._connection_factory(dest, timeout)
        try:
            send_headers = {"Host": dest.host_header, "User-Agent": self._user_agent}
            send_headers.update(headers)
            conn.request(method, dest.path, body=body, headers=send_headers)
            raw = conn.getresponse()
            data = self._read_body(raw, max_body_bytes, deadline) if method != "HEAD" else b""
            merged: dict[str, str] = {}
            for name, value in raw.getheaders():
                key = name.lower()
                merged[key] = f"{merged[key]}, {value}" if key in merged else value
            return HttpResponse(status=raw.status, headers=merged, body=data, url=dest.url)
        finally:
            conn.close()

    def _connect(self, dest: Destination, timeout: float) -> http.client.HTTPConnection:
        if dest.scheme == "https":
            return _PinnedHTTPSConnection(dest.host, dest.port, dest.address, timeout, self._ssl_context)
        return _PinnedHTTPConnection(dest.host, dest.port, dest.address, timeout)
