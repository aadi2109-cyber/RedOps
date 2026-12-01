from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from urllib.parse import urlparse


class ScopeViolation(ValueError):
    """Raised when a requested target is outside the authorized engagement scope."""


# Ports a URL implicitly targets when it names none. Used so an omitted port can
# never slip past a non-empty ``allowed_ports`` allow-list.
DEFAULT_SCHEME_PORTS: dict[str, int] = {"http": 80, "https": 443}


def effective_port(scheme: str | None, explicit_port: int | None) -> int | None:
    """The port a connection will really use: the explicit one, else the scheme default."""
    if explicit_port is not None:
        return explicit_port
    return DEFAULT_SCHEME_PORTS.get((scheme or "").lower())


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

    def check(self, target: str, port: int | None = None, *, emit: bool = True) -> bool:
        """Raise ScopeViolation unless ``target`` (and its effective port) is in scope.

        ``emit=False`` skips publishing SCOPE_REJECTED, for callers on worker
        threads that record the decision and have it published for them.
        """
        reason = self.rejection_reason(target, port)
        if reason is None:
            return True
        if emit:
            self._emit_rejected(target, reason)
        raise ScopeViolation(reason)

    def rejection_reason(self, target: str, port: int | None = None) -> str | None:
        """Why ``target`` is out of scope, or None if it is in scope. Has no side effects."""
        network = self._as_network(target)
        if network is not None:
            return self._network_rejection(network)
        try:
            host, parsed_port = self._normalize_target(target)
        except ScopeViolation as exc:
            return str(exc)
        checked_port = port if port is not None else parsed_port
        if not self.port_allowed(checked_port):
            return f"Port {checked_port} is outside authorized scope."
        if self._is_denied(host):
            return f"Target {host} is explicitly denied."
        if self._is_allowed_ip(host) or self._is_allowed_domain(host):
            return None
        return f"Target {host} is outside authorized scope."

    def port_allowed(self, port: int | None) -> bool:
        """True if ``port`` may be contacted. ``None`` means "no specific port"
        (a bare host); port-level policy for those lives in PolicyEngine."""
        if not self.enforce_ports or not self.scope.allowed_ports or port is None:
            return True
        return port in self.scope.allowed_ports

    def is_allowed_network(self, address) -> bool:
        """True if an IP address falls inside an explicitly authorized CIDR range."""
        return any(address.version == n.version and address in n for n in self._allowed_networks)

    def is_denied_address(self, address) -> bool:
        return any(address.version == n.version and address in n for n in self._denied_networks)

    @staticmethod
    def _as_network(target: str):
        """A CIDR target (``10.0.0.0/24``) as a network, else None."""
        if not isinstance(target, str) or "/" not in target or "://" in target:
            return None
        try:
            return ipaddress.ip_network(target.strip(), strict=False)
        except ValueError:
            return None

    def _network_rejection(self, network) -> str | None:
        # A range is in scope only if ALL of it is: it must sit inside one
        # authorized range and must not overlap any denied range. Checking just
        # the network address would let 10.0.0.0/8 through a 10.0.0.0/24 scope.
        if any(network.version == d.version and network.overlaps(d) for d in self._denied_networks):
            return f"Range {network} overlaps a denied range."
        if any(network.version == a.version and network.subnet_of(a) for a in self._allowed_networks):
            return None
        return f"Range {network} is outside authorized scope."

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
        try:
            # Bare IP literals, including unbracketed IPv6 ("::1"), which
            # urlparse would otherwise split on the first colon.
            return str(ipaddress.ip_address(target.strip())), None
        except ValueError:
            pass
        parsed = urlparse(target if "://" in target else f"//{target}", scheme="target")
        if "://" in target and parsed.scheme not in ("http", "https"):
            raise ScopeViolation(
                f"Target {target!r} has an unsupported scheme {parsed.scheme!r}; use http:// or https:// (or a bare host).")
        try:
            explicit = parsed.port
        except ValueError:
            raise ScopeViolation(f"Target {target!r} has a malformed port.") from None
        host = parsed.hostname or target.split(":")[0]
        return host.lower().strip("."), effective_port(parsed.scheme, explicit)

    def _is_allowed_ip(self, host: str) -> bool:
        try:
            candidate = ipaddress.ip_address(host)
        except ValueError:
            return False
        return self.is_allowed_network(candidate)

    def _is_allowed_domain(self, host: str) -> bool:
        return any(self._domain_matches(host, domain) for domain in self.scope.domains)

    def _is_denied(self, host: str) -> bool:
        if any(self._domain_matches(host, domain) for domain in self.scope.denied_domains):
            return True
        try:
            candidate = ipaddress.ip_address(host)
        except ValueError:
            return False
        return self.is_denied_address(candidate)

    def _domain_matches(self, host: str, domain: str) -> bool:
        normalized = domain.lower().strip(".")
        if normalized.startswith("*."):
            suffix = normalized[2:]
            return host == suffix or host.endswith(f".{suffix}")
        return host == normalized or host.endswith(f".{normalized}")
