from __future__ import annotations

# Import all adapter modules so they self-register with PluginRegistry at import time.
# The v0.1 ADAPTER_REGISTRY dict is retained for backwards-compat reference only;
# v0.2 resolution goes through redops.core.plugin_registry.PluginRegistry.

from redops.adapters.recon.amass import AmassAdapter
from redops.adapters.recon.dnsx import DnsxAdapter
# rustscan is the only port_scan tool; it hands the open ports to the nmap binary for -sV.
from redops.adapters.scanning.rustscan import RustscanAdapter
from redops.adapters.scanning.naabu import NaabuAdapter
from redops.adapters.scanning.nmap_discovery import NmapDiscoveryAdapter
from redops.adapters.scanning.httpx_probe import HttpxAdapter
from redops.adapters.scanning.ffuf import FfufAdapter
from redops.adapters.scanning.gobuster import GobusterAdapter
from redops.adapters.scanning.gau import GauAdapter
from redops.adapters.scanning.nuclei import NucleiAdapter
from redops.adapters.scanning.nvd_cve import NvdCveAdapter
from redops.adapters.scanning.form_crawler import FormCrawlerAdapter
from redops.adapters.scanning.katana import KatanaAdapter
from redops.adapters.scanning.owasp_checker import OwaspCheckerAdapter
from redops.adapters.scanning.traffic_analyzer import TrafficAnalyzerAdapter
from redops.adapters.scanning.asset_analyzer import AssetAnalyzerAdapter
from redops.adapters.exploitation.sqlmap import SqlmapAdapter
from redops.adapters.exploitation.custom_request import CustomRequestAdapter
from redops.adapters.exploitation.dalfox import DalfoxAdapter
from redops.adapters.exploitation.credential_check import CredentialCheckAdapter
from redops.adapters.exploitation.ssrf_probe import SsrfProbeAdapter
from redops.adapters.exploitation.cmdi_probe import CmdiProbeAdapter
# Declarative tools (YAML manifests): subfinder ships as one, and operators add their own under
# ~/.redops/tools. Loaded here so every entry point that imports this module sees them.
from redops.tools.loader import builtin_adapter_class, load_all

TOOL_MANIFEST_REPORT = load_all()
SubfinderAdapter = builtin_adapter_class("subfinder")

ADAPTER_REGISTRY: dict[str, dict[str, type]] = {
    "recon": {
        "subfinder": SubfinderAdapter,
        "amass": AmassAdapter,
        "dnsx": DnsxAdapter,
    },
    "scanning": {
        "rustscan": RustscanAdapter,
        "naabu": NaabuAdapter,
        "nmap_discovery": NmapDiscoveryAdapter,
        "httpx": HttpxAdapter,
        "ffuf": FfufAdapter,
        "gobuster": GobusterAdapter,
        "gau": GauAdapter,
        "nuclei": NucleiAdapter,
        "katana": KatanaAdapter,
    },
    "vuln_analysis": {
        "nvd_cve": NvdCveAdapter,
        "traffic_analyzer": TrafficAnalyzerAdapter,
        "asset_analyzer": AssetAnalyzerAdapter,
    },
    "exploitation": {
        "sqlmap": SqlmapAdapter,
        "custom_request": CustomRequestAdapter,
        "dalfox": DalfoxAdapter,
        "credential_check": CredentialCheckAdapter,
        "ssrf_probe": SsrfProbeAdapter,
        "cmdi_probe": CmdiProbeAdapter,
    },
    "post_exploitation": {},
}
