"""
option_schemas.py — per-capability option allowlists and coercion.

LLM-suggested tool options flow into subprocess argv (nmap --script, nmap -T,
ffuf -w, sqlmap path/level/risk). Because the LLM that produces those options is
fed attacker-controllable finding text (service banners, HTML form field names,
discovered URLs), its output is UNTRUSTED input to a command line. This module is
the containment boundary: every option is validated/coerced here, in the Policy
Enforcement Point, before it can reach an adapter's argv.

Coercion policy: drop or clamp unsafe values rather than fail the whole task,
because a scan should still run without a bad --script rather than abort. Values
with no safe default (e.g. a wordlist path outside the allowed dir) are dropped so
the adapter falls back to its built-in default. Ports are handled separately by
PolicyEngine._enforce_ports.
"""
from __future__ import annotations

import re
from pathlib import Path

from redops.core.opsec import OPSEC_LEVELS, OpsecPolicy

# ── nmap --script ────────────────────────────────────────────────────────────

# A script token must be a bare NSE name/family: lowercase alnum, dots, hyphens,
# optional single trailing '*'. This regex alone defeats argv injection — no
# spaces, no '/', no leading '-', no shell metacharacters, no '..' can pass.
_SCRIPT_TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*\*?$")

# Enumeration / version / discovery families that are safe to run.
_ALLOWED_SCRIPT_FAMILIES = frozenset({
    "banner", "whois", "http", "https", "ssl", "ssh", "ssh2", "ftp", "smb",
    "smb2", "dns", "smtp", "mysql", "ms", "mssql", "rdp", "ldap", "snmp",
    "nbstat", "rpcinfo", "nfs",
})
# Bare NSE categories that are always safe.
_ALLOWED_SCRIPT_CATEGORIES = frozenset({"default", "safe", "discovery", "version"})
# Categories/families that are noisy or intrusive — allowed only at NORMAL+ opsec.
_OPSEC_GATED_SCRIPTS = frozenset({"vuln", "intrusive", "all", "auth"})
# Substrings that mark a destructive/abusable script — always dropped.
_SCRIPT_DENY_SUBSTR = ("brute", "exploit", "dos", "malware", "backdoor",
                       "fetch", "-put", "upload", "shell", "inject", "external")


def clean_nmap_scripts(value, opsec_level: str) -> tuple[str, list[str]]:
    """Return (comma-joined safe scripts or '', notes)."""
    notes: list[str] = []
    tokens = [t.strip() for t in str(value).split(",") if t.strip()]
    kept: list[str] = []
    normal_idx = OPSEC_LEVELS.index("NORMAL")
    cur_idx = OPSEC_LEVELS.index(opsec_level) if opsec_level in OPSEC_LEVELS else normal_idx
    for tok in tokens:
        low = tok.lower()
        if not _SCRIPT_TOKEN_RE.match(low):
            notes.append(f"dropped malformed nmap script token {tok!r}")
            continue
        if any(bad in low for bad in _SCRIPT_DENY_SUBSTR):
            notes.append(f"dropped destructive nmap script {tok!r}")
            continue
        family = low.rstrip("*").rstrip("-").split("-", 1)[0]
        if low in _OPSEC_GATED_SCRIPTS or family in _OPSEC_GATED_SCRIPTS:
            if cur_idx < normal_idx:
                notes.append(f"dropped intrusive nmap script {tok!r} (opsec<{'NORMAL'})")
                continue
            kept.append(low)
        elif family in _ALLOWED_SCRIPT_FAMILIES or low in _ALLOWED_SCRIPT_CATEGORIES:
            kept.append(low)
        else:
            notes.append(f"dropped non-allowlisted nmap script {tok!r}")
    return ",".join(kept), notes


# ── nmap -T timing ───────────────────────────────────────────────────────────

def clean_nmap_timing(value, opsec_level: str) -> tuple[str, list[str]]:
    """Clamp timing to the opsec ceiling. Returns (e.g. 'T2', notes)."""
    ceiling = int(OpsecPolicy(level=opsec_level).nmap_timing[1]) if opsec_level in OPSEC_LEVELS else 3
    if value is None:
        return f"T{ceiling}", []
    m = re.match(r"^-?T?([0-5])$", str(value).strip())
    requested = int(m.group(1)) if m else ceiling
    final = min(requested, ceiling)
    notes = [f"clamped nmap timing T{requested}->T{final} (opsec={opsec_level})"] if final != requested else []
    return f"T{final}", notes


# ── ffuf -w wordlist ─────────────────────────────────────────────────────────

_ALLOWED_WORDLIST_PREFIXES = ("/usr/share/",)

# Sentinel understood by the ffuf adapter: "use your built-in wordlist".
# It is not a filesystem path, so it bypasses the path checks below.
BUILTIN_WORDLIST_SENTINEL = "builtin"


def clean_wordlist(value) -> tuple[str | None, list[str]]:
    """Return (safe path or None, notes). None => drop, adapter uses builtin."""
    p = str(value).strip()
    if p == BUILTIN_WORDLIST_SENTINEL:
        return p, []
    if ".." in p or not p.startswith(_ALLOWED_WORDLIST_PREFIXES):
        return None, [f"dropped wordlist {p!r} (outside {_ALLOWED_WORDLIST_PREFIXES})"]
    if not Path(p).is_file():
        return None, [f"dropped wordlist {p!r} (not a file)"]
    return p, []


# ── sqlmap path / level / risk ───────────────────────────────────────────────

# URL path charset per RFC 3986 (no spaces, no shell metacharacters).
_URL_PATH_RE = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$")


def clean_url_path(value) -> tuple[str, list[str]]:
    p = str(value or "/")
    if not p.startswith("/"):
        p = "/" + p
    if ".." in p or not _URL_PATH_RE.match(p):
        return "/", [f"coerced unsafe path {value!r} -> '/'"]
    return p, []


def clean_int_range(value, lo: int, hi: int, default: int) -> tuple[int, list[str]]:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return default, []
    clamped = max(lo, min(hi, n))
    notes = [f"clamped value {n} -> {clamped} (range {lo}-{hi})"] if clamped != n else []
    return clamped, notes


# ── URL scheme validation for crawler/vuln-scan targets ──────────────────────

def _is_http_url(u: str) -> bool:
    return isinstance(u, str) and (u.startswith("http://") or u.startswith("https://"))


def sanitize_options(capability_id: str, options: dict, opsec_level: str) -> list[str]:
    """
    Validate/coerce `options` in place for a capability. Returns human-readable
    notes describing every change (for the audit log). Never raises.
    """
    if not isinstance(options, dict):
        return []
    notes: list[str] = []

    if capability_id == "port_scan":
        if "scripts" in options and str(options.get("scripts", "")).strip():
            cleaned, n = clean_nmap_scripts(options["scripts"], opsec_level)
            notes += n
            if cleaned:
                options["scripts"] = cleaned
            else:
                options.pop("scripts", None)
        # Always pin timing to the opsec ceiling (nmap's own default ignores opsec).
        timing, n = clean_nmap_timing(options.get("timing"), opsec_level)
        options["timing"] = timing
        notes += n

    elif capability_id == "web_path_discovery":
        if options.get("wordlist"):
            wl, n = clean_wordlist(options["wordlist"])
            notes += n
            if wl is None:
                options.pop("wordlist", None)
            else:
                options["wordlist"] = wl

    elif capability_id == "exploitation":
        path, n = clean_url_path(options.get("path", "/"))
        options["path"] = path
        notes += n
        if "level" in options:
            options["level"], n = clean_int_range(options["level"], 1, 5, 1)
            notes += n
        if "risk" in options:
            options["risk"], n = clean_int_range(options["risk"], 1, 3, 1)
            notes += n

    elif capability_id == "xss_exploitation":
        path, n = clean_url_path(options.get("path", "/"))
        options["path"] = path
        notes += n

    elif capability_id == "credential_exploitation":
        path, n = clean_url_path(options.get("path", "/login"))
        options["path"] = path
        notes += n
        for key in ("user_field", "pass_field"):
            if key in options and (not isinstance(options[key], str) or not options[key].strip()
                                    or len(options[key]) > 64):
                notes.append(f"dropped unsafe {key} {options[key]!r}")
                options.pop(key, None)

    elif capability_id == "custom_request":
        path, n = clean_url_path(options.get("path", "/"))
        options["path"] = path
        notes += n
        if "method" in options:
            method = str(options["method"]).upper()
            if method not in {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}:
                notes.append(f"dropped unsafe method {options['method']!r} -> GET")
                method = "GET"
            options["method"] = method
        if isinstance(options.get("headers"), dict):
            dropped = [k for k in options["headers"] if str(k).strip().lower() in ("host", "content-length")]
            for k in dropped:
                options["headers"].pop(k, None)
            if dropped:
                notes.append(f"dropped caller-supplied header(s) {dropped} (fixed by the scoped client)")

    elif capability_id in ("ssrf_exploitation", "cmdi_exploitation"):
        if isinstance(options.get("targets"), list):
            safe = [t for t in options["targets"]
                    if isinstance(t, dict) and _is_http_url(t.get("url", ""))]
            if len(safe) != len(options["targets"]):
                notes.append(f"dropped {len(options['targets']) - len(safe)} target(s) with non-http url")
            options["targets"] = safe

    elif capability_id == "web_param_discovery":
        if isinstance(options.get("urls"), list):
            before = len(options["urls"])
            options["urls"] = [u for u in options["urls"] if _is_http_url(u)]
            if len(options["urls"]) != before:
                notes.append(f"dropped {before - len(options['urls'])} non-http url(s)")

    elif capability_id in ("http_traffic_analysis", "client_asset_analysis"):
        # The capture path is operator-supplied, never LLM-supplied, but it is
        # still confined here so no caller can point the adapter outside the
        # capture directory.
        if "har_path" in options:
            from redops.core.traffic_sources import TrafficSourceError, resolve_har_path
            try:
                resolve_har_path(options["har_path"])
            except TrafficSourceError as exc:
                notes.append(f"dropped har_path ({exc})")
                options.pop("har_path", None)

    elif capability_id == "web_vuln_scan":
        if isinstance(options.get("targets"), list):
            safe = [t for t in options["targets"]
                    if isinstance(t, dict) and _is_http_url(t.get("url", ""))]
            if len(safe) != len(options["targets"]):
                notes.append(f"dropped {len(options['targets']) - len(safe)} target(s) with non-http url")
            options["targets"] = safe

    return notes
