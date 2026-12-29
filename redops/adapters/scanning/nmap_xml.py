"""Parser for nmap's ``-oX`` XML, used by RustScan's service-identification hand-off.

RedOps no longer has a standalone nmap port-scan adapter: RustScan finds the open
ports and then runs ``nmap -sV`` on just those ports. This module only reads that XML.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET


def parse_nmap_xml(raw: str) -> list[dict]:
    """Return ``[{ip, hostname, open_ports: [{port, protocol, service, version, cpe}]}]``.

    Raises ``ValueError`` when the XML cannot be parsed. Empty input gives ``[]``.
    """
    if not raw.strip():
        return []
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError(f"nmap XML could not be parsed: {exc}") from exc
    results = []
    for host in root.findall("host"):
        address = host.find("address")
        ip = address.get("addr", "") if address is not None else ""
        hostname_node = host.find("./hostnames/hostname")
        hostname = hostname_node.get("name", "") if hostname_node is not None else ""
        open_ports = []
        for port in host.findall("./ports/port"):
            state_node = port.find("state")
            if state_node is None or state_node.get("state") != "open":
                continue
            service_node = port.find("service")
            open_ports.append({
                "port": int(port.get("portid", "0")),
                "protocol": port.get("protocol", "tcp"),
                "service": service_node.get("name", "") if service_node is not None else "",
                "version": _service_version(service_node),
                "cpe": _service_cpes(service_node),
            })
        if open_ports:
            results.append({"ip": ip, "hostname": hostname, "open_ports": open_ports})
    return results


def _service_cpes(service_node) -> list[str]:
    if service_node is None:
        return []
    return [c.text.strip() for c in service_node.findall("cpe") if c.text and c.text.strip()]


def _service_version(service_node) -> str:
    if service_node is None:
        return ""
    parts = [service_node.get("product", ""), service_node.get("version", ""), service_node.get("extrainfo", "")]
    return " ".join(p for p in parts if p)
