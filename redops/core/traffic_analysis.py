"""
traffic_analysis.py — passive analysis of captured HTTP exchanges.

Pure functions over already-captured traffic (from a proxy such as Caido, or any
HAR export). Nothing here sends a request, so it adds no load or noise to the
target. See docs/traffic-analyzer.md.

Captured traffic is untrusted input: bodies and headers are attacker-controlled
text. This module therefore (a) bounds how much of each body it reads, (b) never
copies a secret into a finding — evidence carries parameter names, header names
and masked previews only — and (c) only reports on hosts the caller says are the
engagement target, so third-party traffic in a capture never becomes a finding.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlsplit

MAX_BODY_CHARS = 256 * 1024

Headers = list[tuple[str, str]]


@dataclass
class Exchange:
    method: str
    url: str
    status: int = 0
    request_headers: Headers = field(default_factory=list)
    response_headers: Headers = field(default_factory=list)
    request_body: str = ""
    response_body: str = ""
    # The proxy's own id for the request (Caido), used to skip exchanges already analyzed.
    source_id: str = ""

    @property
    def host(self) -> str:
        return (urlsplit(self.url).hostname or "").lower()

    @property
    def scheme(self) -> str:
        return urlsplit(self.url).scheme.lower()

    def req_header(self, name: str) -> str:
        return _first(self.request_headers, name)

    def resp_header(self, name: str) -> str:
        return _first(self.response_headers, name)

    def resp_headers_all(self, name: str) -> list[str]:
        low = name.lower()
        return [v for k, v in self.response_headers if k.lower() == low]


def _first(headers: Headers, name: str) -> str:
    low = name.lower()
    for k, v in headers:
        if k.lower() == low:
            return v
    return ""


def host_in_target(host: str, target_host: str) -> bool:
    """True for the target itself or any subdomain of it."""
    host, target_host = host.lower().rstrip("."), target_host.lower().rstrip(".")
    return bool(host) and (host == target_host or host.endswith("." + target_host))


def mask(secret: str) -> str:
    """Masked preview that cannot be turned back into the secret."""
    return f"{secret[:4]}…[{len(secret)} chars]" if len(secret) > 8 else "[short value]"


# ── detection tables ─────────────────────────────────────────────────────────

_SECURITY_HEADERS = {
    "content-security-policy": ("Content-Security-Policy missing", "medium", 5.3),
    "x-content-type-options": ("X-Content-Type-Options missing", "low", 3.7),
    "referrer-policy": ("Referrer-Policy missing", "low", 3.1),
}
_SENSITIVE_PARAM = re.compile(
    r"(pass(word|wd)?|pwd|secret|token|api[_-]?key|apikey|auth|session|sess(ion)?id|jwt|signature)", re.I
)
_SESSION_COOKIE = re.compile(r"(sess|sid|token|auth|jwt|login)", re.I)
_SECRET_PATTERNS = [
    ("aws_access_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
]
_STACK_TRACE = re.compile(
    r"(Traceback \(most recent call last\)|at [\w.$]+\([\w.]+\.java:\d+\)|"
    r"System\.\w+Exception|Fatal error: .* on line \d+|Stack trace:|SQLSTATE\[)", re.I
)
_PASSWORD_FIELD = re.compile(r"(?i)(^|[&{,\"'\s])\"?(pass(word|wd)?|pwd)\"?\s*[=:]")


def _finding(check: str, owasp: str, url: str, severity: str, cvss: float, description: str,
             evidence: str, **extra) -> dict:
    return {"check": check, "owasp": owasp, "url": url, "severity": severity, "cvss_score": cvss,
            "description": description, "evidence": evidence, "source": "traffic", **extra}


def _is_html(ex: Exchange) -> bool:
    return "html" in ex.resp_header("content-type").lower()


# ── checks (each takes one exchange, yields (dedupe_key, finding)) ───────────

def _check_headers(ex: Exchange):
    if not (_is_html(ex) and 200 <= ex.status < 300):
        return
    for header, (desc, sev, cvss) in _SECURITY_HEADERS.items():
        if not ex.resp_header(header):
            yield (header, ex.host), _finding(
                f"missing_header_{header.replace('-', '_')}", "A05", ex.url, sev, cvss, desc,
                f"Header '{header}' absent from an HTML response")
    csp = ex.resp_header("content-security-policy").lower()
    if not ex.resp_header("x-frame-options") and "frame-ancestors" not in csp:
        yield ("xfo", ex.host), _finding(
            "missing_clickjacking_protection", "A05", ex.url, "medium", 4.3,
            "No X-Frame-Options or CSP frame-ancestors on an HTML response",
            "Neither X-Frame-Options nor CSP frame-ancestors present")
    if ex.scheme == "https" and not ex.resp_header("strict-transport-security"):
        yield ("hsts", ex.host), _finding(
            "missing_hsts", "A05", ex.url, "medium", 5.3, "HSTS header missing on an HTTPS response",
            "Strict-Transport-Security absent")


def _check_disclosure(ex: Exchange):
    server = ex.resp_header("server")
    if server and re.search(r"\d", server):
        yield ("server", ex.host, server), _finding(
            "server_version_disclosure", "A05", ex.url, "low", 3.1,
            f"Server version disclosed: {server[:80]}", f"Server: {server[:80]}")
    for name in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        val = ex.resp_header(name)
        if val:
            yield (name, ex.host, val), _finding(
                "technology_disclosure", "A05", ex.url, "low", 3.1,
                f"{name} discloses technology: {val[:80]}", f"{name}: {val[:80]}")


def _check_cookies(ex: Exchange):
    for raw in ex.resp_headers_all("set-cookie"):
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].split("=", 1)[0].strip()
        flags = {p.split("=", 1)[0].lower() for p in parts[1:]}
        sessiony = bool(_SESSION_COOKIE.search(name))
        sev, cvss = ("medium", 5.3) if sessiony else ("low", 3.1)
        missing = []
        if ex.scheme == "https" and "secure" not in flags:
            missing.append("Secure")
        if "httponly" not in flags:
            missing.append("HttpOnly")
        if "samesite" not in flags:
            missing.append("SameSite")
        if missing:
            yield ("cookie", ex.host, name), _finding(
                "cookie_missing_flags", "A05", ex.url, sev, cvss,
                f"Cookie '{name}' lacks {', '.join(missing)}",
                f"Set-Cookie name={name}; missing flags: {', '.join(missing)}", cookie=name)


def _check_cors(ex: Exchange):
    acao = ex.resp_header("access-control-allow-origin")
    creds = ex.resp_header("access-control-allow-credentials").lower() == "true"
    origin = ex.req_header("origin")
    if acao and creds and (acao == "null" or (origin and acao == origin and origin not in (ex.url,))):
        yield ("cors", ex.host), _finding(
            "cors_reflects_origin_with_credentials", "A05", ex.url, "high", 7.5,
            "CORS allows credentialed requests from an attacker-controllable origin",
            f"Access-Control-Allow-Origin mirrors the request Origin ({acao[:60]}) with credentials=true")
    elif acao == "*":
        yield ("cors-wild", ex.host), _finding(
            "cors_wildcard", "A05", ex.url, "low", 3.7,
            "CORS allows any origin (*); fine for public data only", "Access-Control-Allow-Origin: *")


def _check_url_secrets(ex: Exchange):
    names = sorted({k for k, _ in parse_qsl(urlsplit(ex.url).query, keep_blank_values=True)
                    if _SENSITIVE_PARAM.search(k)})
    if names:
        path = urlsplit(ex.url).path
        yield ("urlsecret", ex.host, path, tuple(names)), _finding(
            "sensitive_data_in_url", "A02", ex.url.split("?", 1)[0], "medium", 5.3,
            f"Sensitive-looking parameter(s) in the URL query: {', '.join(names)}",
            f"Parameter names only (values not stored): {', '.join(names)}", params=names)


def _check_cleartext(ex: Exchange):
    if ex.scheme != "http":
        return
    auth = ex.req_header("authorization")
    leaked = None
    if auth.lower().startswith(("basic ", "bearer ")):
        leaked = "Authorization header"
    elif ex.request_body and _PASSWORD_FIELD.search(ex.request_body[:MAX_BODY_CHARS]):
        leaked = "password field in the request body"
    if leaked:
        yield ("cleartext", ex.host, urlsplit(ex.url).path), _finding(
            "credentials_over_cleartext_http", "A02", ex.url.split("?", 1)[0], "high", 7.5,
            f"Credentials sent over unencrypted HTTP ({leaked})", f"{ex.method} over http carries a {leaked}")


def _check_response_secrets(ex: Exchange):
    body = ex.response_body[:MAX_BODY_CHARS]
    if not body:
        return
    for label, pattern in _SECRET_PATTERNS:
        m = pattern.search(body)
        if m:
            yield ("secret", ex.host, label, m.group(0)), _finding(
                "secret_in_response", "A02", ex.url, "high", 7.5,
                f"Response body contains what looks like a {label.replace('_', ' ')}",
                f"{label}: {mask(m.group(0))}", secret_type=label)


def _check_errors(ex: Exchange):
    if ex.status >= 500 and ex.response_body and _STACK_TRACE.search(ex.response_body[:MAX_BODY_CHARS]):
        yield ("trace", ex.host, urlsplit(ex.url).path), _finding(
            "verbose_error_stack_trace", "A05", ex.url.split("?", 1)[0], "medium", 5.3,
            "Server error response exposes a stack trace or internal error text",
            f"HTTP {ex.status} with stack-trace markers in the body")


_CHECKS = (_check_headers, _check_disclosure, _check_cookies, _check_cors,
           _check_url_secrets, _check_cleartext, _check_response_secrets, _check_errors)


def analyze_keyed(exchanges: list[Exchange], target_host: str) -> tuple[dict[tuple, dict], dict]:
    """Like ``analyze`` but keeps each finding's deduplication key, so a caller that
    analyzes a capture in increments can tell a finding it already reported."""
    found: dict[tuple, dict] = {}
    analyzed = skipped = 0
    for ex in exchanges:
        if not host_in_target(ex.host, target_host):
            skipped += 1
            continue
        analyzed += 1
        for check in _CHECKS:
            for key, finding in check(ex):
                merge_finding(found, key, finding)
    return found, {"analyzed": analyzed, "skipped_out_of_target": skipped}


def merge_finding(found: dict[tuple, dict], key: tuple, finding: dict) -> None:
    """Add ``finding`` under ``key``, or count one more occurrence of the one already there."""
    if key in found:
        found[key]["occurrences"] = found[key].get("occurrences", 1) + 1
    else:
        finding["occurrences"] = 1
        found[key] = finding


def analyze(exchanges: list[Exchange], target_host: str) -> tuple[list[dict], dict]:
    """Run every passive check. Returns (deduplicated findings, summary counts).

    Only exchanges whose host is the target or one of its subdomains are
    analyzed; everything else is counted as skipped and never reported on.
    """
    found, summary = analyze_keyed(exchanges, target_host)
    return list(found.values()), summary
