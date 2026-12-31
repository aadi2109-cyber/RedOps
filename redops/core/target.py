from __future__ import annotations

import re
from enum import Enum


class TargetType(str, Enum):
    DOMAIN = "domain"
    IP     = "ip"
    CIDR   = "cidr"
    URL    = "url"
    ASN    = "asn"


def detect_target_type(target: str) -> TargetType:
    target = target.strip()
    if target.startswith(("http://", "https://")):
        return TargetType.URL
    if re.match(r"^AS\d+$", target, re.IGNORECASE):
        return TargetType.ASN
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$", target):
        return TargetType.CIDR
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", target):
        return TargetType.IP
    return TargetType.DOMAIN


# Capabilities valid per target type — used by planner filter
TARGET_CAPABILITY_MAP: dict[str, list[str]] = {
    TargetType.DOMAIN: [
        "subdomain_enum", "dns_resolution", "port_scan", "http_probe",
        "web_path_discovery", "web_param_discovery", "vuln_scan", "web_vuln_scan",
        "http_traffic_analysis", "client_asset_analysis", "cve_correlation", "exploitation",
        "custom_request", "xss_exploitation", "credential_exploitation", "ssrf_exploitation", "cmdi_exploitation", "post_exploitation",
    ],
    TargetType.IP: [
        "port_scan", "http_probe", "web_path_discovery", "web_param_discovery", "vuln_scan",
        "web_vuln_scan", "http_traffic_analysis", "client_asset_analysis", "cve_correlation", "exploitation",
        "custom_request", "xss_exploitation", "credential_exploitation", "ssrf_exploitation", "cmdi_exploitation", "post_exploitation",
    ],
    TargetType.CIDR: [
        "host_discovery", "port_scan", "vuln_scan",
        "cve_correlation", "exploitation", "post_exploitation",
    ],
    TargetType.URL: [
        "port_scan", "http_probe", "web_path_discovery", "web_param_discovery",
        "vuln_scan", "web_vuln_scan", "http_traffic_analysis", "client_asset_analysis", "cve_correlation", "exploitation",
        "custom_request", "xss_exploitation", "credential_exploitation", "ssrf_exploitation", "cmdi_exploitation",
    ],
    TargetType.ASN: [
        "host_discovery", "subdomain_enum", "dns_resolution",
        "port_scan", "vuln_scan", "cve_correlation",
    ],
}
