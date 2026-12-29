"""Host fan-out: scan the hosts that recon discovers, not just the engagement target.

Subdomain enumeration and DNS resolution produce `subdomain` / `dns_resolution` findings.
Before this module nothing consumed them, so the web steps only ever ran against the apex.
Here every discovered host gets a decision, and every decision is logged:

* ``scheduled``: in scope and resolving; the per-host capabilities run against it.
* ``skipped``: out of scope, resolves into a denied range, does not resolve, or already done.
  Skipped hosts are recorded (a log line, an audit record and an `out_of_scope_host` finding
  for the scope cases) and never touched.

There is no cap on the number of hosts. The operator sees every decision in the log and the
handoff report. Scope, opsec and gates are still decided by the ExecutionEngine for each task.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

# Run in this order, for each discovered host, when the objective names them.
FANOUT_CAPABILITIES = ("port_scan", "http_probe", "web_path_discovery", "web_param_discovery")

# Service names that mean "speaks HTTP" (an empty name is an unidentified service, treated
# the same way the planner treats it).
HTTP_SERVICES = ("http", "http-alt", "https", "https-alt", "")

_HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")


@dataclass
class HostDecision:
    host: str
    decision: str            # "scheduled" | "skipped"
    reason: str = ""
    sources: list[str] = field(default_factory=list)
    resolved: list[str] = field(default_factory=list)
    scope_related: bool = False   # True: record an out_of_scope_host finding


def normalize_host(value) -> str:
    return str(value or "").strip().strip(".").lower()


def _list(value) -> list[str]:
    return [str(v) for v in value] if isinstance(value, (list, tuple)) else []


def discover_hosts(findings, apex: str) -> dict[str, dict]:
    """host -> {"sources": [...], "resolved": [ips] | None}. ``resolved`` is None when no DNS
    result exists for the host, [] when DNS ran and found nothing. The apex is left out."""
    apex = normalize_host(apex)
    hosts: dict[str, dict] = {}
    for f in findings:
        ftype = getattr(f, "type", "")
        if ftype not in ("subdomain", "dns_resolution"):
            continue
        ev = getattr(f, "evidence", None) or {}
        host = normalize_host(ev.get("value") or getattr(f, "target", "") or getattr(f, "title", ""))
        if not host or host == apex or not _HOSTNAME.match(host):
            continue
        entry = hosts.setdefault(host, {"sources": [], "resolved": None})
        tool = getattr(f, "producing_tool", "") or ftype
        if tool not in entry["sources"]:
            entry["sources"].append(tool)
        if ftype == "dns_resolution":
            ips = [r for r in _list(ev.get("resolved")) if _is_ip(r)]
            entry["resolved"] = sorted(set((entry["resolved"] or []) + ips))
    return hosts


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def decide(hosts: dict[str, dict], scope_gate, done: set[str], dns_ran: bool) -> list[HostDecision]:
    """One decision per discovered host, in a stable order."""
    decisions: list[HostDecision] = []
    for host in sorted(hosts):
        info = hosts[host]
        resolved = info["resolved"]
        d = HostDecision(host=host, decision="skipped", sources=list(info["sources"]),
                         resolved=list(resolved or []))
        if host in done:
            d.reason = "already scanned"
        elif (reason := scope_gate.rejection_reason(host)) is not None:
            d.reason, d.scope_related = reason, True
        elif (denied := _denied_address(scope_gate, d.resolved)) is not None:
            d.reason = f"resolves to {denied}, which is in a denied range"
            d.scope_related = True
        elif resolved is not None and not resolved:
            d.reason = "DNS returned no address"
        elif resolved is None and dns_ran:
            d.reason = "DNS resolution ran but returned no result for this host"
        else:
            d.decision = "scheduled"
        decisions.append(d)
    return decisions


def _denied_address(scope_gate, addresses: list[str]) -> str | None:
    for raw in addresses:
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if scope_gate.is_denied_address(addr):
            return raw
    return None


def http_ports(findings) -> list[int]:
    """Ports among open_port findings that may speak HTTP."""
    ports = set()
    for f in findings:
        if getattr(f, "type", "") != "open_port" or not getattr(f, "port", None):
            continue
        service = (getattr(f, "evidence", None) or {}).get("service", "")
        if service in HTTP_SERVICES:
            ports.add(int(f.port))
    return sorted(ports)


def open_ports(findings) -> list[int]:
    return sorted({int(f.port) for f in findings if getattr(f, "type", "") == "open_port" and getattr(f, "port", None)})


def web_urls(findings) -> list[str]:
    urls = []
    for f in findings:
        if getattr(f, "type", "") != "web_path":
            continue
        url = (getattr(f, "evidence", None) or {}).get("url") or getattr(f, "target", "")
        if url and url not in urls:
            urls.append(url)
    return urls
