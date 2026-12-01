from __future__ import annotations

import json
import subprocess
import http.client
import urllib.request
import urllib.parse
from dataclasses import dataclass

from redops.adapters.base import ToolAdapter
from redops.adapters.results import ErrorKind
from redops.core.plugin_registry import PluginRegistry, ToolMetadata
from redops.models.finding import Finding


_NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_MAX_RESULTS = 20


class NvdCveAdapter(ToolAdapter):
    """Query NVD REST API to correlate service versions with known CVEs."""

    name = "nvd_cve"
    phase = "vuln_analysis"
    requires_network = True
    timeout_seconds = 60

    def __init__(self) -> None:
        self._tool_version = "nvd-api-2.0"
        self._findings_raw: list[dict] = []

    def prepare(self) -> None:
        pass

    def execute(self, target: str, options: dict) -> subprocess.CompletedProcess:
        # Pull service/version strings from options (set by planner _build_options)
        services: list[dict] = options.get("services", [])
        self._findings_raw = []
        for svc in services:
            self.check_cancelled()
            keyword = f"{svc.get('service', '')} {svc.get('version', '')}".strip()
            if not keyword:
                continue
            params = urllib.parse.urlencode({
                "keywordSearch": keyword,
                "resultsPerPage": _MAX_RESULTS,
            })
            url = f"{_NVD_API}?{params}"
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "redops/0.3.2"})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    data = json.loads(resp.read().decode())
                    for vuln in data.get("vulnerabilities", []):
                        cve = vuln.get("cve", {})
                        metrics = cve.get("metrics", {})
                        cvss_score = 0.0
                        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                            entries = metrics.get(key, [])
                            if entries:
                                cvss_score = entries[0].get("cvssData", {}).get("baseScore", 0.0)
                                break
                        desc_list = cve.get("descriptions", [])
                        description = next((d["value"] for d in desc_list if d.get("lang") == "en"), "")
                        self._findings_raw.append({
                            "cve_id": cve.get("id", ""),
                            "service": svc.get("service", ""),
                            "version": svc.get("version", ""),
                            "target": target,
                            "cvss_score": cvss_score,
                            "description": description,
                            "keyword": keyword,
                        })
                self.report.record_ok()
            except (OSError, http.client.HTTPException) as exc:
                self.report.record_failure(ErrorKind.NETWORK, f"NVD request failed: {type(exc).__name__}: {exc}", keyword)
            except ValueError as exc:  # includes json.JSONDecodeError
                self.report.record_failure(ErrorKind.PARSE, f"NVD response was not valid JSON: {exc}", keyword)
        # Return a fake CompletedProcess since we handle output ourselves
        return subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")

    def capture_stdout(self, proc: subprocess.CompletedProcess) -> str:
        return json.dumps(self._findings_raw)

    def capture_stderr(self, proc: subprocess.CompletedProcess) -> str:
        return ""

    def parse(self, raw: str) -> list[dict]:
        try:
            return json.loads(raw) if raw.strip() else []
        except json.JSONDecodeError:
            return []

    def normalize(self, parsed: list[dict]) -> list[dict]:
        return [
            {
                "type": "cve_match",
                "value": item["cve_id"],
                "cve_id": item["cve_id"],
                "target": item["target"],
                "service": item["service"],
                "version": item["version"],
                "cvss_score": item["cvss_score"],
                "description": item["description"],
                "confidence": "HIGH" if item["cvss_score"] >= 7.0 else "MEDIUM",
            }
            for item in parsed
            if item.get("cve_id")
        ]

    def produce_findings(self, normalized: list[dict], engagement_id: str) -> list[Finding]:
        seen: set[str] = set()
        findings = []
        for item in normalized:
            key = f"{item['cve_id']}:{item['target']}"
            if key in seen:
                continue
            seen.add(key)
            severity = "critical" if item["cvss_score"] >= 9.0 else \
                       "high" if item["cvss_score"] >= 7.0 else \
                       "medium" if item["cvss_score"] >= 4.0 else "low"
            findings.append(Finding(
                engagement_id=engagement_id,
                phase=self.phase,
                title=f"{item['cve_id']} — {item['service']} {item['version']}",
                severity=severity,
                description=item["description"],
                evidence=item,
                type=item["type"],
                target=item["target"],
                cvss_score=item["cvss_score"],
                producing_tool=self.name,
                tool_version=self._tool_version,
                producing_module="vuln_analysis",
                raw_output_hash=self.hash_output(str(item)),
            ))
        return findings

    def cleanup(self) -> None:
        self._findings_raw = []


PluginRegistry.get_instance().register(
    "cve_correlation",
    NvdCveAdapter,
    ToolMetadata(
        tool_id="nvd_cve",
        binary_name="",
        binary_version="",
        capabilities=["cve_correlation"],
        supported_phases=["vuln_analysis"],
        input_types=["finding_list"],
        output_schema="cve_list",
        requirements=[],
        estimated_runtime_s=60,
        risk_level="LOW",
        required_privileges="none",
    ),
)
