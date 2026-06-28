from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from urllib.parse import urlparse


class ScopeViolation(ValueError):
    """Raised when a requested target is outside the authorized engagement scope."""


@dataclass(slots=True)
class ScopeDefinition:
    cidr_ranges: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    allowed_ports: list[int] = field(default_factory=list)
    denied_domains: list[str] = field(default_factory=list)
    denied_cidr_ranges: list[str] = field(default_factory=list)


class ScopeGate:
    def __init__(
        self,
        scope: ScopeDefinition,
        enforce_ports: bool = True,
        event_bus=None,
    ) -> None:
        self.scope = scope
        self.enforce_ports = enforce_ports
        self._event_bus = event_bus
        self._allowed_networks = [ipaddress.ip_network(item, strict=False) for item in scope.cidr_ranges]
        self._denied_networks = [ipaddress.ip_network(item, strict=False) for item in scope.denied_cidr_ranges]

    def check(self, target: str, port: int | None = None) -> bool:
        host, parsed_port = self._normalize_target(target)
        checked_port = port if port is not None else parsed_port
        if self.enforce_ports and self.scope.allowed_ports and checked_port is not None and checked_port not in self.scope.allowed_ports:
            self._emit_rejected(target, f"Port {checked_port} is outside authorized scope.")
            raise ScopeViolation(f"Port {checked_port} is outside authorized scope.")
        if self._is_denied(host):
            self._emit_rejected(target, f"Target {host} is explicitly denied.")
            raise ScopeViolation(f"Target {host} is explicitly denied.")
        if self._is_allowed_ip(host) or self._is_allowed_domain(host):
            return True
        self._emit_rejected(target, f"Target {host} is outside authorized scope.")
        raise ScopeViolation(f"Target {host} is outside authorized scope.")

    def _emit_rejected(self, target: str, reason: str) -> None:
        if self._event_bus is None:
            return
        from redops.core.events import Event, SCOPE_REJECTED
        self._event_bus.publish(Event(
            type=SCOPE_REJECTED,
            engagement_id="",
            publisher="scope_gate",
            payload={"target": target, "reason": reason},
        ))

    def _normalize_target(self, target: str) -> tuple[str, int | None]:
        parsed = urlparse(target if "://" in target else f"//{target}", scheme="target")
        host = parsed.hostname or target.split(":")[0]
        return host.lower().strip("."), parsed.port

    def _is_allowed_ip(self, host: str) -> bool:
        try:
            candidate = ipaddress.ip_address(host)
        except ValueError:
            return False
        return any(candidate in network for network in self._allowed_networks)

    def _is_allowed_domain(self, host: str) -> bool:
        return any(self._domain_matches(host, domain) for domain in self.scope.domains)

    def _is_denied(self, host: str) -> bool:
        if any(self._domain_matches(host, domain) for domain in self.scope.denied_domains):
            return True
        try:
            candidate = ipaddress.ip_address(host)
        except ValueError:
            return False
        return any(candidate in network for network in self._denied_networks)

    def _domain_matches(self, host: str, domain: str) -> bool:
        normalized = domain.lower().strip(".")
        if normalized.startswith("*."):
            suffix = normalized[2:]
            return host == suffix or host.endswith(f".{suffix}")
        return host == normalized or host.endswith(f".{normalized}")
