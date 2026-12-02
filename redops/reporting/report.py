from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from redops.kernel.redaction import redact


@dataclass
class ReportFinding:
    finding_id: str
    title: str
    severity: str
    type: str
    target: str
    phase: str
    description: str
    state: str
    cvss_score: float
    producing_tool: str
    evidence: dict[str, Any] = field(default_factory=dict)
    operation_id: str = ""
    evidence_id: str = ""
    evidence_hash: str = ""


@dataclass
class EngagementReport:
    engagement_id: str
    target: str
    target_type: str
    runbook_id: str
    goal: str
    started_at: str
    completed_at: str
    duration_s: float
    findings: list[ReportFinding]
    tool_inventory: dict[str, bool] = field(default_factory=dict)

    # Derived counts (populated by ReportBuilder)
    finding_counts_by_severity: dict[str, int] = field(default_factory=dict)
    finding_counts_by_type: dict[str, int] = field(default_factory=dict)
    critical_findings: list[ReportFinding] = field(default_factory=list)

    # One entry per adapter run (capability, tool, target, status, typed result).
    # A scan is only fully covered when none of these is partial/failed/timed out.
    coverage: list[dict[str, Any]] = field(default_factory=list)

    # Audit ledger health and hash-chain verification at report time.
    audit: dict[str, Any] = field(default_factory=dict)

    @property
    def audit_ok(self) -> bool:
        if not self.audit:
            return True
        return (self.audit.get("health", {}).get("state") != "degraded"
                and self.audit.get("verification", {}).get("ok", True))

    @property
    def incomplete_coverage(self) -> list[dict[str, Any]]:
        return [c for c in self.coverage if not c.get("result", {}).get("complete", True)]


class ReportBuilder:
    def build(self, engagement, findings: list, tool_inventory: dict[str, bool] | None = None,
              coverage: list[dict[str, Any]] | None = None,
              audit: dict[str, Any] | None = None) -> EngagementReport:
        report_findings = []
        for f in findings:
            report_findings.append(ReportFinding(
                finding_id=getattr(f, "finding_id", ""),
                title=getattr(f, "title", ""),
                severity=getattr(f, "severity", "info"),
                type=getattr(f, "type", ""),
                target=getattr(f, "target", ""),
                phase=getattr(f, "phase", ""),
                description=getattr(f, "description", ""),
                state=getattr(f, "state", "observed"),
                cvss_score=float(getattr(f, "cvss_score", 0.0)),
                producing_tool=getattr(f, "producing_tool", ""),
                evidence=redact(dict(getattr(f, "evidence", {}) or {})),
                operation_id=getattr(f, "operation_id", "") or "",
                evidence_id=getattr(f, "evidence_id", "") or "",
                evidence_hash=getattr(f, "evidence_hash", "") or "",
            ))

        by_sev: dict[str, int] = {}
        by_type: dict[str, int] = {}
        for rf in report_findings:
            by_sev[rf.severity] = by_sev.get(rf.severity, 0) + 1
            by_type[rf.type] = by_type.get(rf.type, 0) + 1

        critical = [rf for rf in report_findings if rf.severity in ("critical", "high")]

        started = getattr(engagement, "started_at", None)
        completed = getattr(engagement, "completed_at", None)
        now_str = datetime.now(timezone.utc).isoformat()
        started_str = started.isoformat() if hasattr(started, "isoformat") else str(started or now_str)
        completed_str = completed.isoformat() if hasattr(completed, "isoformat") else str(completed or now_str)
        try:
            duration = (
                datetime.fromisoformat(completed_str) - datetime.fromisoformat(started_str)
            ).total_seconds()
        except Exception:
            duration = 0.0

        return EngagementReport(
            engagement_id=getattr(engagement, "engagement_id", "") or getattr(engagement, "id", ""),
            target=getattr(engagement, "target", ""),
            target_type=getattr(engagement, "target_type", "domain"),
            runbook_id=getattr(engagement, "runbook_id", ""),
            goal=getattr(engagement, "goal_description", ""),
            started_at=started_str,
            completed_at=completed_str,
            duration_s=duration,
            findings=report_findings,
            tool_inventory=tool_inventory or {},
            finding_counts_by_severity=by_sev,
            finding_counts_by_type=by_type,
            critical_findings=critical,
            coverage=list(coverage or []),
            audit=dict(audit or {}),
        )


class JsonReporter:
    def write(self, report: EngagementReport, path: Path) -> None:
        data = {
            "engagement_id": report.engagement_id,
            "target": report.target,
            "target_type": report.target_type,
            "runbook_id": report.runbook_id,
            "goal": report.goal,
            "started_at": report.started_at,
            "completed_at": report.completed_at,
            "duration_s": report.duration_s,
            "summary": {
                "total_findings": len(report.findings),
                "by_severity": report.finding_counts_by_severity,
                "by_type": report.finding_counts_by_type,
                "critical_count": len(report.critical_findings),
                "coverage_complete": not report.incomplete_coverage,
                "incomplete_runs": len(report.incomplete_coverage),
                "audit_ok": report.audit_ok,
            },
            "coverage": report.coverage,
            "audit": report.audit,
            "tool_inventory": report.tool_inventory,
            "findings": [
                {
                    "id": f.finding_id,
                    "title": f.title,
                    "severity": f.severity,
                    "type": f.type,
                    "target": f.target,
                    "phase": f.phase,
                    "state": f.state,
                    "cvss_score": f.cvss_score,
                    "producing_tool": f.producing_tool,
                    "description": f.description,
                    "evidence": f.evidence,
                    "operation_id": f.operation_id,
                    "evidence_id": f.evidence_id,
                    "evidence_hash": f.evidence_hash,
                }
                for f in report.findings
            ],
        }
        path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")


class MarkdownReporter:
    _SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}

    def write(self, report: EngagementReport, path: Path) -> None:
        lines = [
            f"# RedOps Engagement Report",
            f"",
            f"**Engagement:** `{report.engagement_id}`  ",
            f"**Target:** `{report.target}` ({report.target_type})  ",
            f"**Runbook:** {report.runbook_id}  ",
            f"**Goal:** {report.goal}  ",
            f"**Duration:** {report.duration_s:.1f}s  ",
            f"**Period:** {report.started_at} → {report.completed_at}  ",
            f"",
            f"## Summary",
            f"",
            f"| Severity | Count |",
            f"|----------|-------|",
        ]
        for sev in ("critical", "high", "medium", "low", "info"):
            count = report.finding_counts_by_severity.get(sev, 0)
            if count:
                emoji = self._SEV_EMOJI.get(sev, "")
                lines.append(f"| {emoji} {sev.capitalize()} | {count} |")

        if report.audit:
            health = report.audit.get("health", {})
            ver = report.audit.get("verification", {})
            lines += ["", "## Audit", ""]
            if not report.audit_ok:
                lines += ["**Audit trail is degraded or failed verification: do not treat this "
                          "engagement as fully audited.**", ""]
            lines += [f"- Ledger health: {health.get('state', 'unknown')} "
                      f"({health.get('failed_writes', 0)} failed writes, {health.get('buffered', 0)} buffered, "
                      f"{health.get('dropped', 0)} dropped)",
                      f"- Hash chain: {'verified' if ver.get('ok') else 'FAILED'} "
                      f"({ver.get('records', 0)} records, {len(ver.get('errors', []))} errors)"]
            for e in ver.get("errors", [])[:10]:
                lines.append(f"  - line {e.get('line')}: {e.get('kind')}: {e.get('message')}")

        if report.coverage:
            lines += ["", "## Coverage", ""]
            if report.incomplete_coverage:
                lines.append("**Coverage is incomplete: results below may be missing findings.**")
                lines.append("")
            lines += ["| Capability | Tool | Outcome | Operations ok / attempted | First error |",
                      "|---|---|---|---|---|"]
            for c in report.coverage:
                r = c.get("result", {})
                errs = r.get("errors") or []
                first = errs[0]["message"].replace("|", "/") if errs else ""
                lines.append(f"| {c.get('capability')} | {c.get('tool')} | {r.get('outcome')} | "
                             f"{r.get('completed')}/{r.get('attempted')} | {first} |")

        lines += ["", "## Tool Inventory", ""]
        for tool, installed in sorted(report.tool_inventory.items()):
            status = "✅" if installed else "❌"
            lines.append(f"- {status} `{tool}`")

        lines += ["", "## Findings", ""]
        for f in sorted(report.findings, key=lambda x: ("critical","high","medium","low","info").index(x.severity) if x.severity in ("critical","high","medium","low","info") else 99):
            emoji = self._SEV_EMOJI.get(f.severity, "")
            lines += [
                f"### {emoji} {f.title}",
                f"",
                f"- **Severity:** {f.severity}",
                f"- **Type:** `{f.type}`",
                f"- **Target:** `{f.target}`",
                f"- **Phase:** {f.phase}",
                f"- **State:** {f.state}",
                f"- **Tool:** {f.producing_tool}",
            ]
            if f.cvss_score:
                lines.append(f"- **CVSS:** {f.cvss_score}")
            if f.evidence.get("needs_confirmation"):
                lines.append(f"- **Confidence:** {f.evidence.get('confidence', 'LOW')} "
                             "(passive candidate from captured traffic; not confirmed)")
            lines += ["", f"{f.description}", ""]

        path.write_text("\n".join(lines), encoding="utf-8")
