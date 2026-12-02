"""
traffic_checks_access.py — passive access-control, IDOR and SSRF checks over captured
traffic.

Two kinds of check:

* **Per exchange** (``exchange_checks``): SSRF-shaped parameters, open redirects,
  JWT weaknesses, missing CSRF protection, method-override headers, role-bearing
  request fields (mass assignment), GraphQL introspection, reflected forwarding
  headers. They need only the request and its response.
* **Cross request** (``model_checks``): IDOR and broken access control, which only
  show when the same endpoint or object is seen from several identities. They read
  the per-engagement ``EndpointModel``.

Everything here is **passive** and produces **candidates**: nothing sends a request
to the target, so nothing is confirmed. Every finding carries ``confidence``
(``LOW``/``MEDIUM``/``HIGH``) and ``needs_confirmation``. Confirming a candidate by
replaying a modified request is out of scope and, if built, sits behind the
exploitation gate. Evidence holds parameter names, identity labels, status codes,
value shapes and short keyed hashes, never a parameter value, credential or token.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from redops.core.endpoint_model import (
    ANONYMOUS, ROLE_ADMIN, AuthContext, Endpoint, EndpointModel, Param, b64url_json, cookie_pairs,
    leaf_name, normalize_path, request_params, value_shape,
)
from redops.core.traffic_analysis import Exchange, _finding, host_in_target, mask

IDOR = "idor_candidate"
ACCESS = "access_control_issue"
SSRF = "ssrf_candidate"
WEB = "web_vulnerability"

ENUMERATION_THRESHOLD = 5  # distinct objects one identity read on one endpoint

_STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}
_SSRF_NAME = re.compile(
    r"(^|[_.-])(url|uri|link|href|src|source|redirect|redirect_?uri|redirect_?url|return|return_?url|"
    r"returnto|next|continue|callback|webhook|hook|image|image_?url|img|avatar|feed|rss|host|"
    r"hostname|domain|site|dest|destination|target|proxy|fetch|load|remote|endpoint|server|path_?url)"
    r"($|[_.-])", re.I)
_DANGEROUS_SCHEMES = {"file", "gopher", "dict", "ftp", "sftp", "tftp", "ldap", "ldaps", "jar",
                      "netdoc", "php", "expect", "data", "smb"}
_METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "metadata", "100.100.100.200",
                   "fd00:ec2::254", "169.254.170.2"}
_ADMIN_PATH = re.compile(r"/(admin|administrator|internal|manage|management|manager|staff|"
                         r"backoffice|back-office|console|superuser|sysadmin|debug|actuator)(/|$|\.)",
                         re.I)
_ROLE_FIELDS = re.compile(r"^(role|roles|is_?admin|admin|is_?staff|is_?superuser|superuser|"
                          r"permissions?|privileges?|scopes?|groups?|user_?type|account_?type|"
                          r"access_?level|level|tier|plan|verified|is_?verified|approved|"
                          r"user_?id|owner_?id|account_?id|org_?id|tenant_?id|credits?|balance)$", re.I)
_OVERRIDE_HEADERS = ("x-http-method-override", "x-http-method", "x-method-override")
_FORWARD_HEADERS = ("x-forwarded-host", "x-host", "x-forwarded-server", "x-original-host")
_CSRF_NAMES = re.compile(r"(csrf|xsrf|_token$|^token$|authenticity_token|__requestverificationtoken|"
                         r"nonce)", re.I)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")


def _f(check: str, owasp: str, url: str, severity: str, cvss: float, description: str,
       evidence: str, *, finding_type: str, confidence: str, key: tuple, **extra) -> tuple[tuple, dict]:
    finding = _finding(check, owasp, url, severity, cvss, description, evidence,
                       finding_type=finding_type, confidence=confidence, needs_confirmation=True,
                       **extra)
    return key, finding


def _path(ex: Exchange) -> str:
    """The request path with object ids replaced (``/users/{id}``): findings name the
    route, never a particular object's id."""
    return normalize_path(urlsplit(ex.url).path)[0]


def _base_url(ex: Exchange) -> str:
    parts = urlsplit(ex.url)
    return f"{parts.scheme}://{parts.netloc}{_path(ex)}"


# ── SSRF and open redirect ───────────────────────────────────────────────────

def _host_class(host: str, target_host: str) -> str:
    """internal | metadata | target | external for a URL or host value's host part."""
    h = (host or "").lower().strip("[]").rstrip(".")
    if not h:
        return "external"
    if h in _METADATA_HOSTS:
        return "metadata"
    if h == "localhost" or h.endswith(".localhost") or h.endswith(".internal") or h.endswith(".local"):
        return "internal"
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_unspecified:
            return "internal"
        return "external"
    except ValueError:
        pass
    return "target" if host_in_target(h, target_host) else "external"


def _classify_ssrf_value(value: str, target_host: str) -> tuple[str, str]:
    """(shape, host class) of a parameter value. Host class is '' when the value
    names no host."""
    shape = value_shape(value)
    v = value.strip()
    if shape == "url":
        scheme = v.split(":", 1)[0].lower()
        if scheme in _DANGEROUS_SCHEMES:
            return f"{scheme}_url", "dangerous_scheme"
        if scheme not in ("http", "https", "ws", "wss"):
            return "url", ""
        return "url", _host_class(urlsplit(v).hostname or "", target_host)
    if v.startswith("//") and len(v) > 3:
        return "url", _host_class(urlsplit("http:" + v).hostname or "", target_host)
    if shape in ("ip", "hostname"):
        return shape, _host_class(v.split(":")[0] if shape == "hostname" else v, target_host)
    return shape, ""


def _check_ssrf(ex: Exchange, params: list[Param], target_host: str):
    for p in params:
        named = bool(_SSRF_NAME.search(leaf_name(p.name)))
        shape, hclass = _classify_ssrf_value(p.value, target_host)
        if shape not in ("url", "ip", "hostname") and not shape.endswith("_url"):
            continue
        if not named and shape == "hostname":
            continue  # "report.pdf" looks like a hostname; only trust it under an SSRF-ish name
        if hclass in ("metadata", "internal", "dangerous_scheme"):
            sev, cvss, conf = "high", 7.5, "MEDIUM"
            what = {"metadata": "a cloud metadata address", "internal": "an internal or loopback address",
                    "dangerous_scheme": f"a {shape.split('_')[0]}:// URL"}[hclass]
            desc = f"Request parameter '{p.name}' carries {what}; the server may fetch it (SSRF)"
        elif hclass == "external":
            sev, cvss, conf = "medium", 5.3, "LOW"
            desc = (f"Request parameter '{p.name}' carries a URL or host outside the target; "
                    "the server may fetch it (SSRF) or redirect to it")
        elif named:
            sev, cvss, conf = "low", 3.7, "LOW"
            desc = f"Request parameter '{p.name}' takes a URL or host; candidate for SSRF testing"
        else:
            continue
        yield _f("ssrf_parameter", "A10", _base_url(ex), sev, cvss, desc,
                 f"{ex.method} {p.location} parameter '{p.name}' (shape: {shape}, host: {hclass or 'n/a'}; "
                 "value not stored)",
                 finding_type=SSRF, confidence=conf,
                 key=("ssrf", ex.host, _path(ex), p.location, p.name, hclass or shape),
                 param=p.name, location=p.location, value_shape=shape, host_class=hclass or "")


def _check_open_redirect(ex: Exchange, params: list[Param], target_host: str):
    if not (300 <= ex.status < 400):
        return
    location = ex.resp_header("location").strip()
    if not location:
        return
    loc_host = (urlsplit(location if "//" in location else "").hostname or "").lower()
    if not loc_host or host_in_target(loc_host, target_host):
        return
    for p in params:
        v = p.value.strip()
        vhost = (urlsplit(v if "://" in v else ("http:" + v if v.startswith("//") else "")).hostname or "")
        if vhost.lower() == loc_host:
            yield _f("open_redirect", "A01", _base_url(ex), "medium", 6.1,
                     f"Parameter '{p.name}' controls a redirect to another site",
                     f"HTTP {ex.status} Location points at the host given in {p.location} parameter "
                     f"'{p.name}' (an off-target host; value not stored)",
                     finding_type=WEB, confidence="MEDIUM",
                     key=("redirect", ex.host, _path(ex), p.name), param=p.name)
            return


# ── tokens, CSRF, headers ────────────────────────────────────────────────────

def _jwts(ex: Exchange) -> list[tuple[str, str]]:
    """(where, token) for JWTs in the Authorization header or cookies."""
    out = []
    auth = ex.req_header("authorization")
    m = _JWT.search(auth)
    if m:
        out.append(("Authorization header", m.group(0)))
    for name, value in cookie_pairs(ex.req_header("cookie")):
        m = _JWT.search(value)
        if m:
            out.append((f"cookie '{name}'", m.group(0)))
    return out


def _check_jwt(ex: Exchange, auth: AuthContext):
    for where, token in _jwts(ex)[:3]:
        head_seg, payload_seg = token.split(".")[:2]
        header, payload = b64url_json(head_seg), b64url_json(payload_seg)
        if header is None or payload is None:
            continue
        alg = str(header.get("alg", "")).lower()
        accepted = 200 <= ex.status < 300
        if alg in ("none", ""):
            yield _f("jwt_alg_none", "A07", _base_url(ex), "high" if accepted else "medium",
                     8.1 if accepted else 5.3,
                     "JWT with algorithm 'none' (unsigned)" + (" was accepted" if accepted else " was sent"),
                     f"{where}: alg={alg or 'missing'}, response {ex.status}; token {mask(token)}",
                     finding_type=WEB, confidence="HIGH" if accepted else "MEDIUM",
                     key=("jwt-none", ex.host, where, accepted), identity=auth.identity.name)
        if "exp" not in payload:
            yield _f("jwt_without_expiry", "A07", _base_url(ex), "low", 3.7,
                     "JWT has no expiry claim (exp); a stolen token stays valid indefinitely",
                     f"{where}: claims {', '.join(sorted(map(str, payload))[:12])}; token {mask(token)}",
                     finding_type=WEB, confidence="HIGH",
                     key=("jwt-noexp", ex.host, where), identity=auth.identity.name)


def _check_csrf(ex: Exchange, auth: AuthContext, params: list[Param], strict_cookies: set[str]):
    if ex.method not in _STATE_CHANGING or auth.kind != "cookie" or not (200 <= ex.status < 400):
        return
    ctype = ex.req_header("content-type").lower()
    if "json" in ctype:
        return  # cross-site JSON needs a CORS preflight; reported by the CORS check instead
    if any(_CSRF_NAMES.search(k) for k, _ in ex.request_headers):
        return
    if any(_CSRF_NAMES.search(leaf_name(p.name)) for p in params):
        return
    names = {k for k, _ in cookie_pairs(ex.req_header("cookie"))}
    if names and names <= strict_cookies:
        return  # every cookie sent is SameSite=Lax/Strict in this capture
    path = _path(ex)
    yield _f("missing_csrf_protection", "A01", _base_url(ex), "medium", 4.3,
             f"State-changing {ex.method} authenticated by cookie with no CSRF token",
             f"{ex.method} {path}: cookie session, no CSRF header or parameter, "
             f"content type {ctype.split(';')[0] or 'none'}",
             finding_type=WEB, confidence="LOW", key=("csrf", ex.host, ex.method, path))


def _check_method_override(ex: Exchange):
    for name in _OVERRIDE_HEADERS:
        value = ex.req_header(name).strip()
        if value:
            path = _path(ex)
            yield _f("method_override_header", "A01", _base_url(ex), "low", 3.1,
                     f"Requests use {name}; access rules enforced per HTTP method may be bypassable",
                     f"{ex.method} {path} sent {name}: {value[:10].upper()} (response {ex.status})",
                     finding_type=ACCESS, confidence="LOW", key=("override", ex.host, path, name))
            return


def _check_mass_assignment(ex: Exchange, params: list[Param]):
    if ex.method not in _STATE_CHANGING:
        return
    fields = sorted({p.name for p in params if p.location in ("json", "form")
                     and _ROLE_FIELDS.match(leaf_name(p.name))})
    if fields:
        path = _path(ex)
        yield _f("role_field_in_request", "A01", _base_url(ex), "medium", 5.4,
                 f"{ex.method} body carries privilege or ownership fields ({', '.join(fields[:6])}); "
                 "the server may trust them (mass assignment)",
                 f"Field names only (values not stored): {', '.join(fields[:12])}",
                 finding_type=ACCESS, confidence="LOW",
                 key=("mass", ex.host, ex.method, path, tuple(fields)), fields=fields)


def _check_graphql_introspection(ex: Exchange):
    if not (200 <= ex.status < 300) or "__schema" not in (ex.request_body or ""):
        return
    body = ex.response_body or ""
    if "__schema" in body and ("queryType" in body or "\"types\"" in body):
        yield _f("graphql_introspection_enabled", "A05", _base_url(ex), "medium", 5.3,
                 "GraphQL introspection is enabled; the whole schema is readable",
                 f"{ex.method} {_path(ex)}: introspection query answered with a schema",
                 finding_type=WEB, confidence="HIGH", key=("gql", ex.host, _path(ex)))


def _check_forwarded_host(ex: Exchange, target_host: str):
    for name in _FORWARD_HEADERS:
        value = ex.req_header(name).strip().lower()
        host = value.split(",")[0].strip().split(":")[0]
        if not host or host_in_target(host, target_host):
            continue
        location = ex.resp_header("location").lower()
        reflected = host in location or (len(host) > 5 and host in (ex.response_body or "")[:65536].lower())
        if reflected:
            yield _f("forwarded_host_reflected", "A05", _base_url(ex), "medium", 5.4,
                     f"The {name} header is reflected into the response (host header poisoning: "
                     "password-reset links, cache poisoning)",
                     f"{name} named an off-target host that appears in the "
                     f"{'Location header' if host in location else 'response body'} (value not stored)",
                     finding_type=WEB, confidence="MEDIUM",
                     key=("fwdhost", ex.host, _path(ex), name))


def strict_cookie_names(exchanges: list[Exchange]) -> set[str]:
    """Cookie names this capture saw set with SameSite=Lax or Strict."""
    out: set[str] = set()
    for ex in exchanges:
        for raw in ex.resp_headers_all("set-cookie"):
            parts = [p.strip().lower() for p in raw.split(";")]
            name = raw.split("=", 1)[0].strip()
            if any(p in ("samesite=lax", "samesite=strict") for p in parts[1:]):
                out.add(name)
    return out


def exchange_checks(ex: Exchange, auth: AuthContext, target_host: str, strict_cookies: set[str]):
    """Every per-exchange access/SSRF check. Yields (dedupe key, finding)."""
    params = request_params(ex)
    yield from _check_ssrf(ex, params, target_host)
    yield from _check_open_redirect(ex, params, target_host)
    yield from _check_jwt(ex, auth)
    yield from _check_csrf(ex, auth, params, strict_cookies)
    yield from _check_method_override(ex)
    yield from _check_mass_assignment(ex, params)
    yield from _check_graphql_introspection(ex)
    yield from _check_forwarded_host(ex, target_host)


# ── cross-request: IDOR and broken access control ────────────────────────────

def _ok(statuses) -> bool:
    return any(200 <= int(s) < 300 for s in statuses)


def _denied(statuses) -> bool:
    return any(int(s) in (401, 403) for s in statuses)


def _idor_cross_identity(ep: Endpoint):
    """Two or more authenticated identities got 2xx for the same object id."""
    for okey, by_ident in ep.objects.items():
        readers = {name: obs for name, obs in by_ident.items()
                   if name != ANONYMOUS and _ok(obs["status"])}
        if len(readers) < 2:
            continue
        roles = {name: ep.callers.get(name, {}) for name in readers}
        labelled = [n for n in readers if roles[n].get("labelled")]
        non_admin = [n for n in labelled if roles[n].get("role") != ROLE_ADMIN]
        param = okey.split("#", 1)[0]
        same_body = len({obs["body"] for obs in readers.values() if obs["body"]}) == 1
        if len(non_admin) >= 2:
            sev, cvss = "high", 8.1
            conf = "HIGH" if same_body else "MEDIUM"
            names = non_admin
            desc = (f"Identities {', '.join(sorted(names)[:4])} both read the same object through "
                    f"{param} on {ep.method} {ep.template}" +
                    (" and received the same response" if same_body else ""))
        elif len(labelled) >= 2:
            continue  # an admin reading a user's object is expected
        else:
            sev, cvss, conf = "medium", 6.5, "LOW"
            names = sorted(readers)
            desc = (f"Different credentials read the same object through {param} on {ep.method} "
                    f"{ep.template}; name identities in the identities file to confirm")
        yield _f("idor_cross_identity", "A01", ep.url, sev, cvss, desc,
                 f"object {okey} (keyed hash, value not stored) answered 2xx to "
                 f"{len(readers)} identities: {', '.join(sorted(names)[:6])}",
                 finding_type=IDOR, confidence=conf,
                 key=("idor-x", ep.key, param, conf), endpoint=f"{ep.method} {ep.template}",
                 object_param=param, identities=sorted(names)[:6], same_response=same_body)


def _idor_enumeration(ep: Endpoint):
    """One identity read many different objects of the same kind on one endpoint."""
    counts: dict[tuple[str, str], int] = {}
    for okey, by_ident in ep.objects.items():
        param = okey.split("#", 1)[0]
        for name, obs in by_ident.items():
            if _ok(obs["status"]):
                counts[(param, name)] = counts.get((param, name), 0) + 1
    for (param, name), n in sorted(counts.items()):
        if n < ENUMERATION_THRESHOLD:
            continue
        sev = "medium" if name == ANONYMOUS else "low"
        yield _f("idor_object_enumeration", "A01", ep.url, sev, 5.3 if sev == "medium" else 3.7,
                 f"{'Without credentials, ' if name == ANONYMOUS else ''}one identity read {n} different "
                 f"objects through {param} on {ep.method} {ep.template}; check they all belong to it",
                 f"identity {name}: {n} distinct object ids with 2xx (values not stored)",
                 finding_type=IDOR, confidence="LOW", key=("idor-enum", ep.key, param, name),
                 endpoint=f"{ep.method} {ep.template}", object_param=param, identities=[name],
                 distinct_objects=n)


def _bac_unauthenticated(ep: Endpoint):
    """Anonymous 2xx on an endpoint that answers 401/403 to some other request."""
    anon = ep.callers.get(ANONYMOUS)
    if not anon or not _ok(anon["status"]):
        return
    denied_by = sorted(n for n, c in ep.callers.items() if _denied(c["status"]))
    authed = sorted(n for n in ep.callers if n != ANONYMOUS)
    if not denied_by:
        return
    if anon.get("ok_types") == ["html"] and _ADMIN_PATH.search(ep.template):
        return  # handled as an admin route (often a login page)
    yield _f("unauthenticated_access", "A01", ep.url, "high", 7.5,
             f"{ep.method} {ep.template} answered 2xx without credentials, but 401/403 to other requests",
             f"anonymous status {sorted(anon['status'])}; denied for {', '.join(denied_by[:4])}; "
             f"authenticated callers: {len(authed)}",
             finding_type=ACCESS, confidence="MEDIUM", key=("bac-anon", ep.key),
             endpoint=f"{ep.method} {ep.template}")


def _bac_admin_route(ep: Endpoint):
    if not _ADMIN_PATH.search(ep.template):
        return
    for name, caller in sorted(ep.callers.items()):
        if not _ok(caller["status"]):
            continue
        if name == ANONYMOUS:
            only_html = caller.get("ok_types") == ["html"]
            yield _f("admin_route_unauthenticated", "A01", ep.url, "medium" if only_html else "high",
                     5.3 if only_html else 7.5,
                     f"Admin-looking route {ep.method} {ep.template} answered 2xx without credentials"
                     + (" (HTML only: may be a login page)" if only_html else ""),
                     f"anonymous status {sorted(caller['status'])}, response types {caller.get('ok_types')}",
                     finding_type=ACCESS, confidence="LOW" if only_html else "MEDIUM",
                     key=("bac-admin", ep.key, ANONYMOUS), endpoint=f"{ep.method} {ep.template}",
                     identities=[ANONYMOUS])
        elif caller.get("labelled") and caller.get("role") != ROLE_ADMIN:
            yield _f("admin_route_low_privilege", "A01", ep.url, "high", 8.1,
                     f"Admin-looking route {ep.method} {ep.template} answered 2xx to non-admin identity {name}",
                     f"identity {name} (role {caller.get('role')}): status {sorted(caller['status'])}",
                     finding_type=ACCESS, confidence="MEDIUM", key=("bac-admin", ep.key, name),
                     endpoint=f"{ep.method} {ep.template}", identities=[name])


def _bac_role_divergence(ep: Endpoint):
    """A labelled user got 2xx where another labelled user of the same role got 403."""
    labelled = {n: c for n, c in ep.callers.items() if c.get("labelled") and n != ANONYMOUS}
    for role in {c.get("role") for c in labelled.values()}:
        same = {n: c for n, c in labelled.items() if c.get("role") == role}
        allowed = sorted(n for n, c in same.items() if _ok(c["status"]) and not _denied(c["status"]))
        denied = sorted(n for n, c in same.items() if _denied(c["status"]) and not _ok(c["status"]))
        if allowed and denied and not ep.objects:
            yield _f("inconsistent_authorization", "A01", ep.url, "low", 3.7,
                     f"{ep.method} {ep.template}: identities with the same role ({role}) get different "
                     "answers; check which rule is intended",
                     f"2xx for {', '.join(allowed[:4])}; 401/403 for {', '.join(denied[:4])}",
                     finding_type=ACCESS, confidence="LOW", key=("bac-div", ep.key, role),
                     endpoint=f"{ep.method} {ep.template}", identities=allowed[:4] + denied[:4])


_MODEL_CHECKS = (_idor_cross_identity, _idor_enumeration, _bac_unauthenticated, _bac_admin_route,
                 _bac_role_divergence)


def model_checks(model: EndpointModel, target_host: str):
    """Every cross-request check over the engagement's endpoint model."""
    for ep in model.endpoints.values():
        if not host_in_target(ep.host, target_host):
            continue
        for check in _MODEL_CHECKS:
            yield from check(ep)
