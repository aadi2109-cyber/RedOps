from __future__ import annotations

import json
import subprocess
import http.client
import urllib.error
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
            label = f"{svc.get('service', '')} {svc.get('version', '')}".strip()
            cpes = [c for c in (svc.get("cpe") or []) if isinstance(c, str)]
            if isinstance(svc.get("cpe"), str):
                cpes = [svc["cpe"]]
            cpes = [c for c in map(_cpe23, cpes) if c]
            if not cpes:
                # A keyword search on "service version" matches any CVE whose text contains the
                # words (including fixed-in versions and unrelated products), so it is not used.
                if label:
                    self.report.warn(f"no CPE for '{label}'; not guessing CVEs from keywords")
                continue
            for cpe in cpes:
                self._lookup(target, svc, cpe)
        # Return a fake CompletedProcess since we handle output ourselves
        return subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")

    def _lookup(self, target: str, svc: dict, cpe: str) -> None:
        """CVEs NVD lists as affecting exactly this product version (it evaluates version ranges)."""
        url = f"{_NVD_API}?{urllib.parse.urlencode({'cpeName': cpe, 'resultsPerPage': _MAX_RESULTS})}&isVulnerable"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "redops/0.3.2"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode())
        except urllib.error.HTTPError as exc:
            if exc.code == 404:  # NVD does not know this CPE: no CVEs on record for it
                self.report.record_ok()
                return
            self.report.record_failure(ErrorKind.NETWORK, f"NVD request failed: HTTP {exc.code}", cpe)
            return
        except (OSError, http.client.HTTPException) as exc:
            self.report.record_failure(ErrorKind.NETWORK, f"NVD request failed: {type(exc).__name__}: {exc}", cpe)
            return
        except ValueError as exc:  # includes json.JSONDecodeError
            self.report.record_failure(ErrorKind.PARSE, f"NVD response was not valid JSON: {exc}", cpe)
            return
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
                "cpe": cpe,
            })
        self.report.record_ok()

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


def _cpe23(cpe: str) -> str:
    """A CPE 2.3 formatted string from nmap's 2.2 URI form (cpe:/a:vendor:product:version), or ""."""
    cpe = cpe.strip()
    if cpe.startswith("cpe:2.3:"):
        return cpe
    if not cpe.startswith("cpe:/"):
        return ""
    parts = cpe[len("cpe:/"):].split(":")
    if len(parts) < 3 or parts[0] not in ("a", "o", "h"):
        return ""
    parts = (parts + ["*"] * 11)[:11]
    return "cpe:2.3:" + ":".join(p or "*" for p in parts)
