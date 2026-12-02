from __future__ import annotations

# Import all adapter modules so they self-register with PluginRegistry at import time.
# The v0.1 ADAPTER_REGISTRY dict is retained for backwards-compat reference only;
# v0.2 resolution goes through redops.core.plugin_registry.PluginRegistry.

from redops.adapters.recon.subfinder import SubfinderAdapter
from redops.adapters.recon.amass import AmassAdapter
from redops.adapters.recon.dnsx import DnsxAdapter
# rustscan has a lower `priority` than nmap, so it is the preferred port_scan tool when
# installed and nmap is the fallback (import order does not matter).
from redops.adapters.scanning.rustscan import RustscanAdapter
from redops.adapters.scanning.nmap import NmapAdapter
from redops.adapters.scanning.nmap_discovery import NmapDiscoveryAdapter
from redops.adapters.scanning.ffuf import FfufAdapter
from redops.adapters.scanning.nuclei import NucleiAdapter
from redops.adapters.scanning.nvd_cve import NvdCveAdapter
from redops.adapters.scanning.form_crawler import FormCrawlerAdapter
from redops.adapters.scanning.owasp_checker import OwaspCheckerAdapter
from redops.adapters.scanning.traffic_analyzer import TrafficAnalyzerAdapter
from redops.adapters.scanning.asset_analyzer import AssetAnalyzerAdapter
from redops.adapters.exploitation.sqlmap import SqlmapAdapter

ADAPTER_REGISTRY: dict[str, dict[str, type]] = {
    "recon": {
        "subfinder": SubfinderAdapter,
        "amass": AmassAdapter,
        "dnsx": DnsxAdapter,
    },
    "scanning": {
        "rustscan": RustscanAdapter,
        "nmap": NmapAdapter,
        "nmap_discovery": NmapDiscoveryAdapter,
        "ffuf": FfufAdapter,
        "nuclei": NucleiAdapter,
    },
    "vuln_analysis": {
        "nvd_cve": NvdCveAdapter,
        "traffic_analyzer": TrafficAnalyzerAdapter,
        "asset_analyzer": AssetAnalyzerAdapter,
    },
    "exploitation": {
        "sqlmap": SqlmapAdapter,
    },
    "post_exploitation": {},
}
