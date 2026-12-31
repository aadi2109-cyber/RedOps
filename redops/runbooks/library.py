from __future__ import annotations

from redops.models.objective import ObjectiveTemplate
from redops.runbooks.base import Runbook

# ─── Runbook definitions ────────────────────────────────────────────────────

RUNBOOKS: dict[str, Runbook] = {
    "passive-recon": Runbook(
        id="passive-recon",
        name="Passive Recon",
        description="Passive reconnaissance only — no active probing",
        opsec_level="SILENT",
        phases=["recon"],
    ),
    "web-surface": Runbook(
        id="web-surface",
        name="Web Surface Map",
        description="Map the full web-facing attack surface, identify vulnerabilities — read only",
        opsec_level="CAUTIOUS",
        phases=["recon", "scanning", "vuln_analysis"],
        gates=["vuln_analysis"],
    ),
    "api-audit": Runbook(
        id="api-audit",
        name="API Audit",
        description="Recon, scanning and vuln analysis focused on API endpoints",
        opsec_level="CAUTIOUS",
        phases=["recon", "scanning", "vuln_analysis"],
        gates=["vuln_analysis"],
    ),
    "full-pentest": Runbook(
        id="full-pentest",
        name="Full Penetration Test",
        description="Full kill-chain penetration test with exploitation",
        opsec_level="NORMAL",
        phases=["recon", "scanning", "vuln_analysis", "exploitation", "post_exploitation"],
        gates=["exploitation", "post_exploitation"],
    ),
}


def get_runbook(runbook_id: str) -> Runbook:
    if runbook_id not in RUNBOOKS:
        raise KeyError(f"Unknown runbook: {runbook_id!r}. Available: {list(RUNBOOKS)}")
    return RUNBOOKS[runbook_id]


# ─── Objective templates: runbook_id × target_type → list[ObjectiveTemplate] ─

_INTEL_DOMAIN = ObjectiveTemplate(
    id="obj-intel",
    description="Obtain sufficient target intelligence to identify exploitable paths",
    capabilities=["subdomain_enum", "dns_resolution", "port_scan", "http_probe", "web_path_discovery", "web_param_discovery"],
    success_criteria=["at_least_1_observed:open_port", "at_least_1_observed:web_path"],
    gate=False,
)

_INTEL_IP = ObjectiveTemplate(
    id="obj-intel-ip",
    description="Enumerate services and web surface on target IP",
    capabilities=["port_scan", "http_probe", "web_path_discovery", "web_param_discovery"],
    success_criteria=["at_least_1_observed:open_port", "at_least_1_observed:web_path"],
    gate=False,
)

_INTEL_CIDR = ObjectiveTemplate(
    id="obj-intel-cidr",
    description="Discover live hosts and enumerate services in CIDR range",
    capabilities=["host_discovery", "port_scan"],
    success_criteria=["at_least_1_verified:open_port"],
    gate=False,
)

_VULN_IDENTIFY = ObjectiveTemplate(
    id="obj-vuln",
    description="Identify at least one exploitable vulnerability with sufficient evidence",
    capabilities=["web_param_discovery", "vuln_scan", "web_vuln_scan", "cve_correlation"],
    success_criteria=["at_least_1_observed:vulnerability"],
    gate=True,
)

_EXPLOIT = ObjectiveTemplate(
    id="obj-exploit",
    description="Demonstrate exploitation of identified vulnerability",
    # custom_request is a foundational send-a-crafted-request primitive, not a vuln-class
    # specific tool (see the exploitation-expansion plan); it never asserts the finding
    # itself, so the success criterion below still only looks for a confirmed exploited_vuln.
    capabilities=["exploitation", "custom_request", "xss_exploitation", "credential_exploitation", "ssrf_exploitation", "cmdi_exploitation"],
    success_criteria=["at_least_1_reportable:exploited_vuln"],
    gate=True,
)

_CONFIRM = ObjectiveTemplate(
    id="obj-confirm",
    description="Confirm goal success condition is met",
    capabilities=["post_exploitation"],
    success_criteria=["goal_condition_matched"],
    gate=True,
)

_SURFACE_DOMAIN = ObjectiveTemplate(
    id="obj-surface",
    description="Fully enumerate web-facing attack surface",
    # web_param_discovery is the prerequisite of web_vuln_scan (see capability_registry);
    # without it the surface-vulns objective's web_vuln_scan could never be unblocked.
    capabilities=["subdomain_enum", "dns_resolution", "port_scan", "http_probe", "web_path_discovery", "web_param_discovery"],
    success_criteria=["at_least_1_verified:web_path"],
    gate=False,
)

_SURFACE_VULNS = ObjectiveTemplate(
    id="obj-surface-vulns",
    description="Identify vulnerabilities on mapped surface",
    capabilities=["vuln_scan", "web_vuln_scan", "cve_correlation"],
    success_criteria=["at_least_1_observed:vulnerability"],
    gate=True,
)

# Passive: reads traffic a proxy (Caido) or a HAR export already holds for the target and
# sends nothing to it. A silent or missing capture asks the operator (wait, import a HAR
# file, skip, abort) instead of failing quietly. Last in the chain so a capture waiting on
# the operator never holds up the active objectives. Not used for cidr/asn targets, which
# have no single host to filter the capture on.
_TRAFFIC_ANALYSIS = ObjectiveTemplate(
    id="obj-traffic-analysis",
    description="Analyze captured HTTP traffic and keep and analyze its JS/CSS/HTML (proxy or HAR) for the target, passively",
    capabilities=["http_traffic_analysis", "client_asset_analysis"],
    success_criteria=["at_least_1_observed:web_vulnerability"],
    gate=False,
)

_RECON_ONLY = ObjectiveTemplate(
    id="obj-passive-recon",
    description="Gather passive intelligence on the target",
    capabilities=["subdomain_enum", "dns_resolution"],
    success_criteria=["at_least_1_verified:dns_resolution"],
    gate=False,
)

OBJECTIVE_TEMPLATE_MAP: dict[str, dict[str, list[ObjectiveTemplate]]] = {
    "full-pentest": {
        "domain": [_INTEL_DOMAIN, _VULN_IDENTIFY, _EXPLOIT, _CONFIRM],
        "ip":     [_INTEL_IP,     _VULN_IDENTIFY, _EXPLOIT, _CONFIRM],
        "cidr":   [_INTEL_CIDR,   _VULN_IDENTIFY, _EXPLOIT, _CONFIRM],
        "url":    [_INTEL_IP,     _VULN_IDENTIFY, _EXPLOIT, _CONFIRM],
        "asn":    [_INTEL_CIDR,   _VULN_IDENTIFY, _EXPLOIT, _CONFIRM],
    },
    "web-surface": {
        "domain": [_SURFACE_DOMAIN, _SURFACE_VULNS, _TRAFFIC_ANALYSIS],
        "ip":     [_INTEL_IP,       _SURFACE_VULNS, _TRAFFIC_ANALYSIS],
        "url":    [_INTEL_IP,       _SURFACE_VULNS, _TRAFFIC_ANALYSIS],
        "cidr":   [_INTEL_CIDR,     _SURFACE_VULNS],
        "asn":    [_SURFACE_DOMAIN, _SURFACE_VULNS],
    },
    "api-audit": {
        "domain": [_SURFACE_DOMAIN, _SURFACE_VULNS, _TRAFFIC_ANALYSIS],
        "ip":     [_INTEL_IP,       _SURFACE_VULNS, _TRAFFIC_ANALYSIS],
        "url":    [_INTEL_IP,       _SURFACE_VULNS, _TRAFFIC_ANALYSIS],
        "cidr":   [_INTEL_CIDR,     _SURFACE_VULNS],
        "asn":    [_SURFACE_DOMAIN, _SURFACE_VULNS],
    },
    "passive-recon": {
        "domain": [_RECON_ONLY],
        "asn":    [_RECON_ONLY],
        "ip":     [_RECON_ONLY],
        "cidr":   [_RECON_ONLY],
        "url":    [_RECON_ONLY],
    },
}
