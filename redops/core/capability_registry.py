from __future__ import annotations

from redops.core.capability import Capability

CAPABILITY_REGISTRY: dict[str, Capability] = {
    "subdomain_enum": Capability(
        id="subdomain_enum", name="Subdomain Enumeration", phase="recon",
        input_type="domain", output_type="subdomain_list",
        finding_types=["subdomain"],
        requires=[], enables=["dns_resolution", "port_scan"],
        target_types=["domain", "asn"],
        opsec_min="SILENT", noise_level="LOW",
        parallelisable=True, idempotent=True,
        estimated_duration_s=60,
    ),
    "dns_resolution": Capability(
        id="dns_resolution", name="DNS Resolution", phase="recon",
        input_type="host_list", output_type="finding_list",
        finding_types=["dns_resolution"],
        requires=["subdomain_enum"], enables=["port_scan", "web_path_discovery"],
        target_types=["domain", "asn"],
        opsec_min="SILENT", noise_level="LOW",
        parallelisable=False, idempotent=True,
        estimated_duration_s=30,
    ),
    "host_discovery": Capability(
        id="host_discovery", name="Host Discovery", phase="scanning",
        input_type="cidr", output_type="host_list",
        finding_types=["live_host"],
        requires=[], enables=["port_scan"],
        target_types=["cidr", "asn"],
        opsec_min="CAUTIOUS", noise_level="LOW",
        parallelisable=False, idempotent=True,
        estimated_duration_s=60,
    ),
    "port_scan": Capability(
        id="port_scan", name="Port Scan", phase="scanning",
        input_type="host_list", output_type="port_map",
        finding_types=["open_port", "service"],
        requires=[], enables=["web_path_discovery", "vuln_scan"],
        target_types=["domain", "ip", "cidr"],
        opsec_min="CAUTIOUS", noise_level="MEDIUM",
        parallelisable=False, idempotent=True,
        estimated_duration_s=300,
    ),
    "http_probe": Capability(
        id="http_probe", name="HTTP Probe", phase="scanning",
        input_type="port_map", output_type="web_host_list",
        finding_types=["web_host"],
        requires=["port_scan"], enables=["web_path_discovery", "web_param_discovery"],
        target_types=["domain", "ip", "url"],
        # One GET per open port: which ports speak HTTP, with status, title, server, technologies.
        opsec_min="CAUTIOUS", noise_level="LOW",
        parallelisable=True, idempotent=True,
        estimated_duration_s=60,
        default_port=80,
    ),
    "web_path_discovery": Capability(
        id="web_path_discovery", name="Web Path Discovery", phase="scanning",
        input_type="port_map", output_type="path_list",
        finding_types=["web_path"],
        requires=["port_scan"], enables=["web_param_discovery", "vuln_scan"],
        target_types=["domain", "ip", "url"],
        opsec_min="CAUTIOUS", noise_level="MEDIUM",
        parallelisable=True, idempotent=False,
        estimated_duration_s=120,
        default_port=80,
    ),
    "web_param_discovery": Capability(
        id="web_param_discovery", name="Web Parameter Discovery", phase="scanning",
        input_type="path_list", output_type="param_list",
        finding_types=["web_form", "web_param"],
        requires=["web_path_discovery"], enables=["web_vuln_scan", "exploitation"],
        target_types=["domain", "ip", "url"],
        opsec_min="CAUTIOUS", noise_level="LOW",
        parallelisable=True, idempotent=True,
        estimated_duration_s=30,
        default_port=80,
    ),
    "vuln_scan": Capability(
        id="vuln_scan", name="Vulnerability Scan", phase="vuln_analysis",
        input_type="port_map", output_type="finding_list",
        finding_types=["vulnerability"],
        requires=["port_scan"], enables=["cve_correlation", "exploitation"],
        target_types=["domain", "ip", "url"],
        opsec_min="CAUTIOUS", noise_level="HIGH",
        parallelisable=True, idempotent=False,
        estimated_duration_s=180,
        default_port=80,
    ),
    "web_vuln_scan": Capability(
        id="web_vuln_scan", name="Web Vulnerability Scan", phase="vuln_analysis",
        input_type="path_list", output_type="finding_list",
        finding_types=["vulnerability", "web_vulnerability"],
        requires=["web_param_discovery"], enables=["exploitation"],
        target_types=["domain", "ip", "url"],
        opsec_min="CAUTIOUS", noise_level="HIGH",
        parallelisable=True, idempotent=False,
        estimated_duration_s=120,
        default_port=80,
    ),
    "http_traffic_analysis": Capability(
        id="http_traffic_analysis", name="HTTP Traffic Analysis", phase="vuln_analysis",
        input_type="capture", output_type="finding_list",
        finding_types=["web_vulnerability", "idor_candidate", "access_control_issue", "ssrf_candidate"],
        requires=[], enables=[],
        target_types=["domain", "ip", "url"],
        # Reads traffic already captured by a proxy; sends nothing to the target.
        # IDOR / access-control / SSRF results are passive candidates, not confirmed.
        opsec_min="SILENT", noise_level="LOW",
        parallelisable=True, idempotent=True,
        estimated_duration_s=30,
    ),
    "client_asset_analysis": Capability(
        id="client_asset_analysis", name="Client Asset Analysis", phase="vuln_analysis",
        input_type="capture", output_type="finding_list",
        finding_types=["exposed_secret", "client_side_vulnerability"],
        requires=[], enables=[],
        target_types=["domain", "ip", "url"],
        # Stores and analyzes JS/CSS/HTML already captured by a proxy; sends nothing.
        opsec_min="SILENT", noise_level="LOW",
        parallelisable=True, idempotent=True,
        estimated_duration_s=60,
    ),
    "cve_correlation": Capability(
        id="cve_correlation", name="CVE Correlation", phase="vuln_analysis",
        input_type="finding_list", output_type="finding_list",
        finding_types=["cve_match"],
        requires=["port_scan"], enables=["exploitation"],
        target_types=["domain", "ip", "cidr", "url"],
        opsec_min="SILENT", noise_level="LOW",
        parallelisable=False, idempotent=True,
        estimated_duration_s=30,
    ),
    "exploitation": Capability(
        id="exploitation", name="Exploitation", phase="exploitation",
        input_type="finding_list", output_type="finding_list",
        finding_types=["exploited_vuln", "credential", "session"],
        requires=["web_param_discovery"], enables=["post_exploitation"],
        target_types=["domain", "ip", "url"],
        opsec_min="NORMAL", noise_level="HIGH",
        parallelisable=False, idempotent=False,
        estimated_duration_s=300,
        default_port=80,
    ),
    "credential_exploitation": Capability(
        id="credential_exploitation", name="Credential Exploitation", phase="exploitation",
        input_type="finding_list", output_type="finding_list",
        finding_types=["credential"],
        requires=["web_param_discovery"], enables=["post_exploitation"],
        target_types=["domain", "ip", "url"],
        opsec_min="NORMAL", noise_level="HIGH",
        parallelisable=False, idempotent=False,
        estimated_duration_s=60,
        default_port=80,
    ),
    "xss_exploitation": Capability(
        id="xss_exploitation", name="XSS Exploitation", phase="exploitation",
        input_type="finding_list", output_type="finding_list",
        finding_types=["exploited_vuln"],
        requires=["web_param_discovery"], enables=["post_exploitation"],
        target_types=["domain", "ip", "url"],
        opsec_min="NORMAL", noise_level="HIGH",
        parallelisable=False, idempotent=False,
        estimated_duration_s=180,
        default_port=80,
    ),
    "ssrf_exploitation": Capability(
        id="ssrf_exploitation", name="SSRF Exploitation", phase="exploitation",
        input_type="finding_list", output_type="finding_list",
        finding_types=["exploited_vuln"],
        requires=["web_param_discovery"], enables=["post_exploitation"],
        target_types=["domain", "ip", "url"],
        opsec_min="NORMAL", noise_level="HIGH",
        parallelisable=False, idempotent=False,
        estimated_duration_s=60,
        default_port=80,
    ),
    "cmdi_exploitation": Capability(
        id="cmdi_exploitation", name="Command Injection Exploitation", phase="exploitation",
        input_type="finding_list", output_type="finding_list",
        finding_types=["exploited_vuln"],
        requires=["web_param_discovery"], enables=["post_exploitation"],
        target_types=["domain", "ip", "url"],
        opsec_min="NORMAL", noise_level="HIGH",
        parallelisable=False, idempotent=False,
        estimated_duration_s=90,
        default_port=80,
    ),
    "custom_request": Capability(
        id="custom_request", name="Custom HTTP Request", phase="exploitation",
        input_type="finding_list", output_type="finding_list",
        finding_types=[],
        requires=["web_param_discovery"], enables=["post_exploitation"],
        target_types=["domain", "ip", "url"],
        opsec_min="NORMAL", noise_level="HIGH",
        parallelisable=False, idempotent=False,
        estimated_duration_s=30,
        default_port=80,
    ),
    "post_exploitation": Capability(
        id="post_exploitation", name="Post Exploitation", phase="post_exploitation",
        input_type="session", output_type="finding_list",
        finding_types=["privilege_level", "credential", "lateral_path"],
        requires=["exploitation"], enables=[],
        target_types=["domain", "ip"],
        opsec_min="NORMAL", noise_level="HIGH",
        parallelisable=False, idempotent=False,
        estimated_duration_s=300,
    ),
}


# Binary/adapter names (what an LLM tool-calling loop or operator tends to name
# a tool) mapped to the capability id that implements it. Single canonical
# vocabulary: anything resolving a tool/binary name to a capability imports
# this rather than hand-maintaining its own copy.
TOOL_ALIASES: dict[str, str] = {
    "nmap": "port_scan",
    "subfinder": "subdomain_enum",
    "amass": "subdomain_enum",
    "dnsx": "dns_resolution",
    "httpx": "http_probe",
    "ffuf": "web_path_discovery",
    "form_crawler": "web_param_discovery",
    "owasp_checker": "web_vuln_scan",
    "nuclei": "vuln_scan",
    "nvd_cve": "cve_correlation",
    "traffic_analyzer": "http_traffic_analysis",
    "asset_analyzer": "client_asset_analysis",
    "sqlmap": "exploitation",
    "custom_request": "custom_request",
    "dalfox": "xss_exploitation",
    "credential_check": "credential_exploitation",
    "ssrf_probe": "ssrf_exploitation",
    "cmdi_probe": "cmdi_exploitation",
}

assert all(cap_id in CAPABILITY_REGISTRY for cap_id in TOOL_ALIASES.values()), (
    "TOOL_ALIASES references a capability id not in CAPABILITY_REGISTRY"
)


def get_capability(cap_id: str) -> Capability:
    if cap_id not in CAPABILITY_REGISTRY:
        raise KeyError(f"Unknown capability: {cap_id}")
    return CAPABILITY_REGISTRY[cap_id]


def get_unblocked(completed_capability_ids: list[str]) -> list[Capability]:
    """Returns capabilities whose requires are all satisfied by completed_capability_ids."""
    return [
        cap for cap in CAPABILITY_REGISTRY.values()
        if all(r in completed_capability_ids for r in cap.requires)
        and cap.id not in completed_capability_ids
    ]
