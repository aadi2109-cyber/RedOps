"""
asset_analysis.py — static analysis of captured client-side files (JS, HTML, CSS,
source maps) for leaked secrets and client-side vulnerabilities.

Pure functions over text a proxy already captured: nothing here sends a request.
Analysis is pattern matching plus a light statement/variable tokenizer, not a JS
parser, so every DOM finding is a *candidate* for a human to confirm. See
docs/traffic-analyzer.md ("Client asset store").

The asset text is untrusted and is the client's source code. Two rules follow:

* Secrets never leave this module unmasked. ``mask_secrets`` replaces each one with
  a preview (``AKIA…[20 chars]``) and the asset store only ever writes that masked
  text; findings carry masked previews and masked snippets only.
* Text is bounded (``MAX_ASSET_CHARS``) and every regex is linear or bounded, so a
  hostile file cannot make the analyzer hang.
"""
from __future__ import annotations

import bisect
import hashlib
import math
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from redops.core.traffic_analysis import _SECRET_PATTERNS, host_in_target, mask
from redops.kernel.redaction import _SCHEME_TOKEN, _USERINFO

MAX_ASSET_CHARS = 5 * 1024 * 1024
MAX_FINDINGS_PER_CHECK = 20
MAX_ENDPOINTS = 200
SNIPPET_CHARS = 160

# ── secrets ──────────────────────────────────────────────────────────────────

# (label, pattern, severity, cvss). Vendor patterns are precise; the traffic
# analyzer's set is reused so both report the same names for the same key.
_EXTRA_SECRET_PATTERNS = [
    ("stripe_secret_key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b")),
    ("sendgrid_api_key", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b")),
    ("twilio_api_key", re.compile(r"\bSK[0-9a-f]{32}\b")),
    ("mailgun_api_key", re.compile(r"\bkey-[0-9a-zA-Z]{32}\b")),
    ("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("azure_storage_key", re.compile(r"AccountKey=[A-Za-z0-9+/=]{80,}")),
]
_VENDOR_PATTERNS = [(label, rx) for label, rx in _SECRET_PATTERNS if label != "private_key"]
_VENDOR_PATTERNS += _EXTRA_SECRET_PATTERNS
# Keys that are public by design when they appear in browser code (still worth a look:
# they are often unrestricted). Everything else is a real leak.
_LOW_RISK_SECRETS = {"google_api_key"}
# The whole PEM block, so the key body is masked, not just its header line.
_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"
    r"[\s\S]{0,10000}?(?:-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----|$)")
_ASSIGNED_SECRET = re.compile(
    r"(?i)\b(?P<name>[A-Za-z0-9_$]{0,40}?(?:api[_-]?key|apikey|secret|token|passw(?:or)?d|"
    r"client[_-]?secret|access[_-]?key|private[_-]?key|auth[_-]?key))[\"']?\s*[:=]\s*"
    r"[\"'`](?P<val>[^\"'`\s]{12,200})[\"'`]")
_COMMENT_CREDENTIAL = re.compile(
    r"(?i)(?://|/\*|<!--)[^\n]{0,80}?\b(?P<name>pass(?:word|wd)?|pwd|secret|api[_-]?key|token)\b"
    r"\s*[:=]\s*(?P<val>[^\s*\"'<>]{6,100})")
_PLACEHOLDER = re.compile(
    r"(?i)(x{4,}|\*{3,}|your[_-]|example|placeholder|changeme|dummy|sample|test|"
    r"\$\{|\{\{|<%|process\.env|undefined|null|true|false|^[a-z_.]+$|^[A-Z_.]+$)")
_MIN_ENTROPY = 3.5


def entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


@dataclass(frozen=True)
class SecretHit:
    label: str
    start: int
    end: int
    value: str
    generic: bool = False  # found by name + entropy, not by a vendor pattern

    @property
    def preview(self) -> str:
        return mask(self.value)

    @property
    def fingerprint(self) -> str:
        """Stable id for deduplication that cannot be turned back into the value."""
        return hashlib.sha256(self.value.encode("utf-8", "replace")).hexdigest()[:16]


def find_secrets(text: str) -> list[SecretHit]:
    """Every secret-looking span in ``text``, non-overlapping, in order."""
    text = text[:MAX_ASSET_CHARS]
    hits: list[SecretHit] = []
    for m in _PRIVATE_KEY_BLOCK.finditer(text):
        hits.append(SecretHit("private_key", m.start(), m.end(), m.group(0)))
    for label, rx in _VENDOR_PATTERNS:
        for m in rx.finditer(text):
            hits.append(SecretHit(label, m.start(), m.end(), m.group(0)))
    for rx, label in ((_ASSIGNED_SECRET, "hardcoded_credential"), (_COMMENT_CREDENTIAL, "credential_in_comment")):
        for m in rx.finditer(text):
            val = m.group("val")
            if _PLACEHOLDER.search(val):
                continue
            if label == "hardcoded_credential" and entropy(val) < _MIN_ENTROPY:
                continue
            hits.append(SecretHit(label, m.start("val"), m.end("val"), val, generic=True))
    for m in _SCHEME_TOKEN.finditer(text):
        if not _PLACEHOLDER.search(m.group("tok")):
            hits.append(SecretHit("bearer_or_basic_credential", m.start("tok"), m.end("tok"),
                                  m.group("tok"), generic=True))
    for m in _USERINFO.finditer(text):
        if any(c in m.group(0) for c in "\"'+`$(){}"):
            continue  # string concatenation in code, not credentials in a URL
        hits.append(SecretHit("url_credentials", m.start(), m.end() - 1, m.group(0)[:-1], generic=True))
    # Keep the earliest, then longest, span where hits overlap (vendor before generic).
    hits.sort(key=lambda h: (h.start, -(h.end - h.start), h.generic))
    out: list[SecretHit] = []
    for h in hits:
        if out and h.start < out[-1].end:
            continue
        out.append(h)
    return out


@dataclass
class Masked:
    """``text`` with every secret replaced, plus a map from original offsets to masked ones."""
    text: str
    hits: list[SecretHit]
    _starts: list[int] = field(default_factory=list, repr=False)
    _shift: list[int] = field(default_factory=list, repr=False)

    def offset(self, original: int) -> int:
        i = bisect.bisect_right(self._starts, original) - 1
        if i < 0:
            return original
        h = self.hits[i]
        if original < h.end:  # inside a secret: snap to the start of its placeholder
            return h.start + (self._shift[i - 1] if i else 0)
        return original + self._shift[i]

    def snippet(self, start: int, end: int) -> str:
        return self.text[self.offset(start):self.offset(end)]


def mask_secrets(text: str) -> Masked:
    """Replace each secret in ``text`` with its masked preview."""
    hits = find_secrets(text)
    parts: list[str] = []
    starts: list[int] = []
    shift: list[int] = []
    pos = delta = 0
    for h in hits:
        parts.append(text[pos:h.start])
        placeholder = h.preview
        parts.append(placeholder)
        delta += len(placeholder) - (h.end - h.start)
        starts.append(h.start)
        shift.append(delta)
        pos = h.end
    parts.append(text[pos:])
    return Masked("".join(parts), hits, starts, shift)


# ── classification ───────────────────────────────────────────────────────────

ASSET_KINDS = ("html", "js", "css", "sourcemap")
_JS_TYPES = ("javascript", "ecmascript", "x-javascript")


def classify(url: str, content_type: str) -> str | None:
    """The asset kind of a response, or None when it is not a client-side text file."""
    path = urlsplit(url).path.lower()
    ct = (content_type or "").split(";")[0].strip().lower()
    if path.endswith(".map") and ct in ("", "application/json", "application/octet-stream", "text/plain"):
        return "sourcemap"
    if ct == "text/html" or ct == "application/xhtml+xml":
        return "html"
    if ct == "text/css":
        return "css"
    if any(t in ct for t in _JS_TYPES):
        return "js"
    if ct in ("", "application/octet-stream", "text/plain"):
        for ext, kind in ((".js", "js"), (".mjs", "js"), (".css", "css"), (".html", "html"), (".htm", "html")):
            if path.endswith(ext):
                return kind
    return None


# ── client-side checks ───────────────────────────────────────────────────────

_SOURCES = re.compile(
    r"\b(?:document\.(?:URL|documentURI|referrer|baseURI|cookie)|"
    r"(?:window\.|document\.|self\.|top\.)?location\.(?:hash|search|href|pathname)|"
    r"window\.name|(?:e|ev|evt|event|msg|message)\.data\b|"
    r"URLSearchParams\(\s*(?:window\.)?location)")
_SINKS = [
    ("innerHTML", re.compile(r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)")),
    ("insertAdjacentHTML", re.compile(r"\.insertAdjacentHTML\s*\(")),
    ("document.write", re.compile(r"\bdocument\.write(?:ln)?\s*\(")),
    ("eval", re.compile(r"(?<![\w.$])eval\s*\(")),
    ("Function", re.compile(r"\bnew\s+Function\s*\(")),
    ("setTimeout(string)", re.compile(
        r"\bset(?:Timeout|Interval)\s*\((?!\s*(?:function\b|\(|async\b|[A-Za-z_$][\w$]*\s*(?:=>|[,)])))")),
    ("jQuery.html", re.compile(r"\.(?:html|append|prepend|before|after|replaceWith)\s*\((?!\s*\))")),
    ("location assignment", re.compile(r"(?<![\w$])(?:window\.|document\.)?location(?:\.href)?\s*=(?!=)")),
    ("srcdoc", re.compile(r"\.srcdoc\s*=(?!=)")),
]
_STATEMENT_END = re.compile(r"[;\n]")
_VAR_FROM_SOURCE = re.compile(r"\b(?:var|let|const)\s+([A-Za-z_$][\w$]{0,40})\s*=\s*([^;\n]{0,300})")
_MESSAGE_LISTENER = re.compile(r"addEventListener\(\s*[\"']message[\"']|\bonmessage\s*=(?!=)")
_POSTMESSAGE_WILDCARD = re.compile(r"\.postMessage\s*\([^;\n]{0,300}?,\s*[\"']\*[\"']\s*\)")
_WEB_STORAGE_SECRET = re.compile(
    r"(?i)\b(?P<store>local|session)Storage\s*(?:\.setItem\(\s*[\"'](?P<k1>[^\"']{0,60})[\"']|"
    r"\[\s*[\"'](?P<k2>[^\"']{0,60})[\"']\s*\]\s*=(?!=)|\.(?P<k3>[A-Za-z_$][\w$]{0,60})\s*=(?!=))")
_SENSITIVE_STORAGE_KEY = re.compile(r"(?i)(token|jwt|auth|session|secret|passw|api[_-]?key|credential)")
_SOURCE_MAP_REF = re.compile(r"[#@]\s*sourceMappingURL=(?!data:)([^\s*'\"]{1,500})")
_INTERNAL_HOST = re.compile(
    r"(?i)\b(?:https?|wss?)://(?P<host>localhost|127(?:\.\d{1,3}){3}|10(?:\.\d{1,3}){3}|"
    r"192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|169\.254(?:\.\d{1,3}){2}|"
    r"[a-z0-9.-]{1,200}\.(?:internal|local|corp|lan|intranet|localdomain))(?::\d{1,5})?")
_ENDPOINT_CALLS = [
    re.compile(r"\bfetch\(\s*[\"'`]([^\"'`\s]{1,300})[\"'`]"),
    re.compile(r"\baxios(?:\.(?:get|post|put|patch|delete|head|request))?\(\s*[\"'`]([^\"'`\s]{1,300})[\"'`]"),
    re.compile(r"\.open\(\s*[\"'](?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)[\"']\s*,\s*[\"'`]([^\"'`\s]{1,300})[\"'`]"),
    re.compile(r"\$\.(?:get|post|ajax|getJSON)\(\s*[\"']([^\"'\s]{1,300})[\"']"),
    re.compile(r"[\"'`](/(?:api|v\d{1,2}|graphql|rest|internal|admin|auth|oauth)(?:[/?][^\"'`\s<>]{0,200})?)[\"'`]"),
    re.compile(r"[\"'`](https?://[^\"'`\s<>]{1,300}/(?:api|v\d{1,2}|graphql|rest)(?:[/?][^\"'`\s<>]{0,200})?)[\"'`]"),
]
_TAG = re.compile(r"<(?P<name>script|a|link)\b(?P<attrs>[^>]{0,2000})>", re.I)
_ATTR = re.compile(r"""([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")
_INLINE_SCRIPT = re.compile(r"<script\b(?![^>]*\bsrc\s*=)[^>]{0,500}>\s*[^<\s]", re.I)


def _attrs(raw: str) -> dict[str, str]:
    return {m.group(1).lower(): (m.group(2) or m.group(3) or m.group(4) or "") for m in _ATTR.finditer(raw)}


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _statement_end(text: str, start: int, limit: int = 400) -> int:
    m = _STATEMENT_END.search(text, start, min(len(text), start + limit))
    return m.start() if m else min(len(text), start + limit)


def _finding(check: str, category: str, url: str, severity: str, cvss: float, description: str,
             evidence: str, **extra) -> dict:
    return {"check": check, "category": category, "url": url, "severity": severity, "cvss_score": cvss,
            "description": description, "evidence": evidence, "source": "client_asset", **extra}


@dataclass
class AssetResult:
    findings: list[dict]
    endpoints: list[str]
    third_party: list[dict]  # {"url", "kind", "has_integrity"} referenced from an HTML page


def _secret_findings(url: str, kind: str, masked: Masked):
    for h in masked.hits:
        low = h.label in _LOW_RISK_SECRETS
        if h.generic:
            sev, cvss, conf = "medium", 5.3, "LOW"
        elif low:
            sev, cvss, conf = "low", 3.7, "MEDIUM"
        else:
            sev, cvss, conf = "high", 7.5, "HIGH"
        desc = f"{kind.upper()} file contains what looks like a {h.label.replace('_', ' ')}"
        if low:
            desc += " (often public by design in browser code; check its API restrictions)"
        yield ("secret", h.label, h.fingerprint), _finding(
            "secret_in_client_asset", "secret", url, sev, cvss, desc,
            f"{h.label}: {h.preview}", secret_type=h.label, line=_line(masked.text, masked.offset(h.start)),
            confidence=conf, fingerprint=h.fingerprint)


def _dom_findings(url: str, text: str, masked: Masked):
    count = 0
    seen_lines: set[tuple[str, int]] = set()
    # 1) source in the same statement as a sink, to the right of the sink
    for sink, rx in _SINKS:
        for m in rx.finditer(text):
            end = _statement_end(text, m.end())
            src = _SOURCES.search(text, m.end(), end)
            if not src:
                continue
            line = _line(text, m.start())
            if (sink, line) in seen_lines:
                continue
            seen_lines.add((sink, line))
            yield ("dom", sink, line), _finding(
                "dom_xss_candidate", "dom_xss", url, "medium", 6.1,
                f"Possible DOM XSS: {src.group(0)} reaches {sink}",
                masked.snippet(max(m.start() - 40, 0), min(end, m.start() + SNIPPET_CHARS)),
                sink=sink, source_expr=src.group(0), line=line, confidence="LOW")
            count += 1
            if count >= MAX_FINDINGS_PER_CHECK:
                return
    # 2) one hop: `var x = <source>` and later a sink statement that uses x
    for v in _VAR_FROM_SOURCE.finditer(text):
        src = _SOURCES.search(v.group(2))
        if not src:
            continue
        name = re.escape(v.group(1))
        window_end = min(len(text), v.end() + 3000)
        uses = re.compile(rf"(?<![\w$.]){name}(?![\w$])")
        for sink, rx in _SINKS:
            for m in rx.finditer(text, v.end(), window_end):
                end = _statement_end(text, m.end())
                if not uses.search(text, m.end(), end):
                    continue
                line = _line(text, m.start())
                if (sink, line) in seen_lines:
                    continue
                seen_lines.add((sink, line))
                yield ("dom", sink, line), _finding(
                    "dom_xss_candidate", "dom_xss", url, "medium", 6.1,
                    f"Possible DOM XSS: {src.group(0)} flows through '{v.group(1)}' to {sink}",
                    masked.snippet(max(m.start() - 40, 0), min(end, m.start() + SNIPPET_CHARS)),
                    sink=sink, source_expr=src.group(0), line=line, confidence="LOW")
                count += 1
                if count >= MAX_FINDINGS_PER_CHECK:
                    return


def _messaging_findings(url: str, text: str, masked: Masked):
    for i, m in enumerate(_MESSAGE_LISTENER.finditer(text)):
        if i >= MAX_FINDINGS_PER_CHECK:
            break
        body = text[m.end():m.end() + 1500]
        if "origin" in body:
            continue
        line = _line(text, m.start())
        yield ("pm-listener", line), _finding(
            "postmessage_listener_without_origin_check", "messaging", url, "medium", 5.4,
            "A message event handler does not appear to check event.origin",
            masked.snippet(m.start(), min(len(text), m.start() + SNIPPET_CHARS)),
            line=line, confidence="LOW")
    for i, m in enumerate(_POSTMESSAGE_WILDCARD.finditer(text)):
        if i >= MAX_FINDINGS_PER_CHECK:
            break
        line = _line(text, m.start())
        yield ("pm-wildcard", line), _finding(
            "postmessage_wildcard_target", "messaging", url, "low", 3.1,
            "postMessage is sent with target origin '*', so any window can receive it",
            masked.snippet(m.start(), min(m.end(), m.start() + SNIPPET_CHARS)), line=line, confidence="MEDIUM")


def _storage_findings(url: str, text: str, masked: Masked):
    for i, m in enumerate(_WEB_STORAGE_SECRET.finditer(text)):
        if i >= MAX_FINDINGS_PER_CHECK * 5:
            break
        key = m.group("k1") or m.group("k2") or m.group("k3") or ""
        if not _SENSITIVE_STORAGE_KEY.search(key):
            continue
        store = f"{m.group('store').lower()}Storage"
        sev, cvss = ("medium", 4.3) if store == "localStorage" else ("low", 3.1)
        yield ("storage", store, key), _finding(
            "sensitive_data_in_web_storage", "storage", url, sev, cvss,
            f"'{key}' is kept in {store}, where any script on the origin (including injected script) can read it",
            f"{store} key '{key}'", storage=store, key=key, line=_line(text, m.start()), confidence="MEDIUM")


def _disclosure_findings(url: str, kind: str, text: str, target_host: str):
    if kind == "sourcemap":
        yield ("sourcemap-exposed",), _finding(
            "source_map_exposed", "disclosure", url, "medium", 5.3,
            "A JavaScript source map is served; it can reveal original source, comments and file layout",
            "Source map body was captured from the target", confidence="HIGH")
    elif kind in ("js", "css"):
        m = _SOURCE_MAP_REF.search(text[-4096:]) or _SOURCE_MAP_REF.search(text[:4096])
        if m:
            map_url = urljoin(url, m.group(1))
            yield ("sourcemap-ref", map_url), _finding(
                "source_map_reference", "disclosure", url, "low", 3.1,
                "File references a source map; if it is served it exposes original source",
                f"sourceMappingURL -> {map_url}", map_url=map_url, confidence="MEDIUM")
    hosts = sorted({m.group("host").lower() for m in _INTERNAL_HOST.finditer(text)
                    if not host_in_target(m.group("host"), target_host)})
    if hosts:
        yield ("internal-hosts",), _finding(
            "internal_endpoint_disclosure", "disclosure", url, "low", 3.1,
            "Client code references internal hosts or private addresses",
            f"Hosts: {', '.join(hosts[:10])}", hosts=hosts[:10], confidence="MEDIUM")


def _html_findings(url: str, text: str, csp: str, target_host: str, third_party: list[dict]):
    blank_count = sri_count = 0
    for m in _TAG.finditer(text):
        name, attrs = m.group("name").lower(), _attrs(m.group("attrs"))
        if name == "a" and attrs.get("target", "").lower() == "_blank":
            href = urljoin(url, attrs.get("href", ""))
            rel = attrs.get("rel", "").lower()
            other = urlsplit(href).hostname and not host_in_target(urlsplit(href).hostname or "", target_host)
            if other and "noopener" not in rel and "noreferrer" not in rel and blank_count < MAX_FINDINGS_PER_CHECK:
                blank_count += 1
                yield ("blank", urlsplit(href).hostname), _finding(
                    "unsafe_target_blank", "html", url, "low", 2.6,
                    "External link opens with target=_blank and no rel=noopener (reverse tabnabbing in older browsers)",
                    f"<a target=_blank> to {urlsplit(href).hostname}", line=_line(text, m.start()),
                    confidence="MEDIUM")
            continue
        if name == "script":
            ref, kind = attrs.get("src", ""), "js"
        elif name == "link" and "stylesheet" in attrs.get("rel", "").lower():
            ref, kind = attrs.get("href", ""), "css"
        else:
            continue
        if not ref:
            continue
        full = urljoin(url, ref)
        host = urlsplit(full).hostname or ""
        if not host or host_in_target(host, target_host):
            continue
        has_sri = bool(attrs.get("integrity"))
        third_party.append({"url": full, "kind": kind, "has_integrity": has_sri})
        if not has_sri and sri_count < MAX_FINDINGS_PER_CHECK:
            sri_count += 1
            yield ("sri", full), _finding(
                "missing_subresource_integrity", "html", url, "low", 3.7,
                f"Third-party {'script' if kind == 'js' else 'stylesheet'} is loaded without an integrity attribute",
                f"{name} from {host} without integrity=", third_party_url=full, confidence="HIGH")
    policy = _script_policy(csp)
    if policy and "'unsafe-inline'" in policy and not re.search(r"'(?:nonce-|sha(?:256|384|512)-|strict-dynamic)", policy):
        inline = _INLINE_SCRIPT.search(text)
        if inline:
            yield ("csp-inline",), _finding(
                "csp_allows_inline_script", "html", url, "medium", 4.7,
                "Page has inline scripts and its CSP allows 'unsafe-inline', so the CSP does not stop injected script",
                "script-src/default-src contains 'unsafe-inline' without nonces or hashes",
                line=_line(text, inline.start()), confidence="HIGH")


def _script_policy(csp: str) -> str:
    directives = {}
    for part in (csp or "").split(";"):
        bits = part.strip().split(None, 1)
        if bits:
            directives[bits[0].lower()] = bits[1].lower() if len(bits) > 1 else ""
    return directives.get("script-src", directives.get("default-src", ""))


def extract_endpoints(text: str) -> list[str]:
    found: set[str] = set()
    for rx in _ENDPOINT_CALLS:
        for m in rx.finditer(text):
            value = m.group(1)
            if value.startswith(("data:", "blob:", "javascript:")):
                continue
            found.add(value)
            if len(found) >= MAX_ENDPOINTS:
                return sorted(found)
    return sorted(found)


def analyze_asset(url: str, kind: str, text: str, *, target_host: str, csp: str = "",
                  masked: Masked | None = None) -> AssetResult:
    """Run every check that applies to one asset. ``url`` should already be redacted."""
    text = text[:MAX_ASSET_CHARS]
    masked = masked or mask_secrets(text)
    found: dict[tuple, dict] = {}
    third_party: list[dict] = []

    def add(gen):
        for key, finding in gen:
            found.setdefault(key, finding)

    add(_secret_findings(url, kind, masked))
    if kind in ("js", "html"):
        add(_dom_findings(url, text, masked))
        add(_messaging_findings(url, text, masked))
        add(_storage_findings(url, text, masked))
    add(_disclosure_findings(url, kind, text, target_host))
    if kind == "html":
        add(_html_findings(url, text, csp, target_host, third_party))
    endpoints = extract_endpoints(masked.text) if kind in ("js", "html") else []
    return AssetResult(list(found.values()), endpoints, third_party)
