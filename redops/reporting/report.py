from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from redops.kernel.redaction import redact

SCHEMA = "redops.findings/1"
SEVERITIES = ("critical", "high", "medium", "low", "info")
# Plain facts about the attack surface. They are listed per host, not as findings to work on.
SURFACE_TYPES = frozenset({"open_port", "service", "web_path", "web_form", "web_param", "subdomain",
                           "dns_resolution", "live_host", "out_of_scope_host", "web_host"})
_EVIDENCE_CHARS = 1500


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
    port: int | None = None
    path: str = ""
    cve_id: str = ""
    capability: str = ""
    tool_version: str = ""
    # How to look at it again: the tool, capability, target and the options the run used.
    recheck: dict[str, Any] = field(default_factory=dict)

    @property
    def needs_confirmation(self) -> bool:
        return bool(self.evidence.get("needs_confirmation"))

    @property
    def model_suggested(self) -> bool:
        """The model's own claim (cites tool findings, not confirmed by any tool run)."""
        return self.type == "model_suggestion" or bool(self.evidence.get("model_suggested"))

    @property
    def cited(self) -> list[str]:
        return [str(i) for i in (self.evidence.get("cited") or [])]

    @property
    def group(self) -> str:
        """"surface" for plain facts, "issue" for anything a tester should look at."""
        if self.severity == "info" and self.type in SURFACE_TYPES and not self.needs_confirmation:
            return "surface"
        return "issue"

    @property
    def short_id(self) -> str:
        return (self.finding_id or "")[:8]

    @property
    def location(self) -> str:
        loc = self.target
        if self.port:
            loc += f":{self.port}"
        return loc + (self.path or "")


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

    # How the run went: status, verdict ("complete" / "INCOMPLETE"), reasons, llm_enabled,
    # failed_objectives, unrun_capabilities. Empty when the run summary is not available.
    run: dict[str, Any] = field(default_factory=dict)
    # The authorized scope and rules of engagement the run was confirmed against.
    scope: dict[str, Any] = field(default_factory=dict)
    # Operator gate decisions: {phase, decision, actor, at}.
    gates: list[dict[str, Any]] = field(default_factory=list)

    @property
    def audit_ok(self) -> bool:
        if not self.audit:
            return True
        return (self.audit.get("health", {}).get("state") != "degraded"
                and self.audit.get("verification", {}).get("ok", True))

    @property
    def incomplete_coverage(self) -> list[dict[str, Any]]:
        return [c for c in self.coverage if not c.get("result", {}).get("complete", True)]

    @property
    def issues(self) -> list[ReportFinding]:
        """Findings to work on: confirmed ones first, then unconfirmed passive candidates."""
        order = {s: i for i, s in enumerate(SEVERITIES)}
        rows = [f for f in self.findings if f.group == "issue"]
        return sorted(rows, key=lambda f: (f.needs_confirmation, order.get(f.severity, 99), f.location))

    @property
    def surface(self) -> list[ReportFinding]:
        return [f for f in self.findings if f.group == "surface"]

    @property
    def not_covered(self) -> list[str]:
        """Everything the reader should not assume was tested, in plain words."""
        out: list[str] = []
        for u in self.run.get("unrun_capabilities") or []:
            out.append(f"{u['capability']} did not run ({u['reason']})")
        for f in self.run.get("failed_objectives") or []:
            out.append(f"objective failed: {str(f)[:200]}")
        for c in self.incomplete_coverage:
            r = c.get("result", {})
            out.append(f"{c.get('capability')} via {c.get('tool')}: {r.get('outcome')} "
                       f"({r.get('failed', 0)}/{r.get('attempted', 0)} operations failed)")
        for g in self.gates:
            if g.get("decision") == "declined":
                out.append(f"gate '{g.get('phase')}' was declined by {g.get('actor')}: its steps did not run")
        skipped = [c for c in self.coverage if str(c.get("status", "")).startswith(("operator_", "blocked", "audit_"))]
        for c in skipped:
            out.append(f"{c.get('capability')} via {c.get('tool')}: {c.get('status')}")
        no_cpe = sorted({
            f"{f.target}:{f.port}" for f in self.findings
            if f.type == "open_port" and (f.evidence or {}).get("service") and not (f.evidence or {}).get("cpe")
        })
        if no_cpe:
            out.append("CVE lookup skipped, no CPE for the service on: " + ", ".join(no_cpe[:20])
                       + (f" and {len(no_cpe) - 20} more" if len(no_cpe) > 20 else ""))
        missing = sorted(t for t, installed in self.tool_inventory.items() if not installed)
        if missing:
            out.append("not installed on the machine that ran this: " + ", ".join(missing))
        return out


class ReportBuilder:
    def build(self, engagement, findings: list, tool_inventory: dict[str, bool] | None = None,
              coverage: list[dict[str, Any]] | None = None,
              audit: dict[str, Any] | None = None, *,
              run: dict[str, Any] | None = None, scope: dict[str, Any] | None = None,
              gates: list[dict[str, Any]] | None = None,
              operations: dict[str, dict[str, Any]] | None = None) -> EngagementReport:
        ops = operations or {}
        report_findings = []
        for f in findings:
            op_id = getattr(f, "operation_id", "") or ""
            op = ops.get(op_id, {})
            capability = getattr(f, "source_capability", "") or op.get("capability", "")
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
                operation_id=op_id,
                evidence_id=getattr(f, "evidence_id", "") or "",
                evidence_hash=getattr(f, "evidence_hash", "") or "",
                port=getattr(f, "port", None),
                path=getattr(f, "path", None) or "",
                cve_id=getattr(f, "cve_id", None) or "",
                capability=capability,
                tool_version=getattr(f, "tool_version", "") or "",
                recheck=({"tool": op.get("tool") or getattr(f, "producing_tool", ""), "capability": capability,
                          "target": op.get("target", ""), "options": op.get("options", {}),
                          "operation_id": op_id} if op_id else {}),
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
            run=dict(run or {}),
            scope=dict(scope or {}),
            gates=list(gates or []),
        )


def _finding_dict(f: ReportFinding) -> dict[str, Any]:
    return {
        "id": f.finding_id,
        "title": f.title,
        "severity": f.severity,
        "type": f.type,
        "group": f.group,
        "confirmed": not f.needs_confirmation,
        "model_suggested": f.model_suggested,
        "cited": f.cited,
        "target": f.target,
        "port": f.port,
        "path": f.path,
        "cve_id": f.cve_id,
        "phase": f.phase,
        "state": f.state,
        "cvss_score": f.cvss_score,
        "producing_tool": f.producing_tool,
        "tool_version": f.tool_version,
        "capability": f.capability,
        "description": f.description,
        "evidence": f.evidence,
        "recheck": f.recheck,
        "operation_id": f.operation_id,
        "evidence_id": f.evidence_id,
        "evidence_hash": f.evidence_hash,
    }


finding_dict = _finding_dict


class JsonReporter:
    def write(self, report: EngagementReport, path: Path) -> None:
        issues = report.issues
        data = {
            "schema": SCHEMA,
            "engagement_id": report.engagement_id,
            "target": report.target,
            "target_type": report.target_type,
            "runbook_id": report.runbook_id,
            "goal": report.goal,
            "started_at": report.started_at,
            "completed_at": report.completed_at,
            "duration_s": report.duration_s,
            "run": report.run,
            "scope": report.scope,
            "gates": report.gates,
            "not_covered": report.not_covered,
            "summary": {
                "total_findings": len(report.findings),
                "issues": len(issues),
                "confirmed_issues": sum(1 for f in issues if not f.needs_confirmation),
                "surface_facts": len(report.surface),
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
            "findings": [_finding_dict(f) for f in report.findings],
        }
        path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")


class MarkdownReporter:
    """The handoff report: what was run, what was found, what was not covered, and how to look again."""

    _SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}

    def render(self, report: EngagementReport) -> str:
        lines: list[str] = []
        self._header(report, lines)
        self._scope(report, lines)
        self._not_covered(report, lines)
        self._summary(report, lines)
        self._issues(report, lines)
        self._surface(report, lines)
        self._audit(report, lines)
        self._coverage(report, lines)
        return "\n".join(lines).rstrip() + "\n"

    def write(self, report: EngagementReport, path: Path) -> None:
        path.write_text(self.render(report), encoding="utf-8")

    # ── sections ────────────────────────────────────────────────────────────

    def _header(self, r: EngagementReport, out: list[str]) -> None:
        run = r.run
        out += [f"# RedOps report: `{r.target}`", ""]
        out += [f"- **Engagement:** `{r.engagement_id}`",
                f"- **Target:** `{r.target}` ({r.target_type})",
                f"- **Runbook:** {r.runbook_id}",
                f"- **Goal:** {r.goal or '-'}",
                f"- **Period:** {r.started_at} → {r.completed_at} ({r.duration_s:.1f}s)"]
        if run.get("llm_enabled") is not None:
            mode = "off: no model was called; runbook templates and the default planner order were used" \
                if run.get("llm_enabled") is False else "on"
            out.append(f"- **LLM:** {mode}")
        if run.get("status"):
            verdict = run.get("verdict", "")
            out.append(f"- **Run result:** {verdict or run['status']} (engine status `{run['status']}`)")
            for reason in run.get("reasons") or []:
                out.append(f"  - {reason}")
        else:
            out.append("- **Run result:** not recorded (the run summary was not found; coverage below comes from the ledger)")
        out.append("")

    def _scope(self, r: EngagementReport, out: list[str]) -> None:
        s = r.scope
        if not s and not r.gates:
            return
        out += ["## Scope and rules of engagement", ""]
        if s:
            out += [f"- **Authorized domains:** {', '.join(s.get('domains') or []) or '-'}",
                    f"- **Authorized networks:** {', '.join(s.get('cidr_ranges') or []) or '-'}",
                    f"- **Authorized ports:** {', '.join(map(str, s.get('allowed_ports') or [])) or 'any'}"]
            denied = list(s.get("denied_domains") or []) + list(s.get("denied_cidr_ranges") or [])
            if denied:
                out.append(f"- **Denied:** {', '.join(denied)}")
            if s.get("opsec_level"):
                out.append(f"- **Opsec level:** {s['opsec_level']}")
            if s.get("confirmed_by"):
                out.append(f"- **Plan confirmed by:** {s['confirmed_by']}")
        for g in r.gates:
            out.append(f"- **Gate `{g.get('phase')}`:** {g.get('decision')} by {g.get('actor')}")
        out.append("")

    def _not_covered(self, r: EngagementReport, out: list[str]) -> None:
        items = r.not_covered
        out += ["## Not covered", ""]
        if not items:
            out += ["Nothing recorded as skipped or failed. This is not a statement that nothing was missed.", ""]
            return
        out += ["Do not assume these were tested:", ""]
        out += [f"- {i}" for i in items]
        out.append("")

    def _summary(self, r: EngagementReport, out: list[str]) -> None:
        issues = r.issues
        confirmed = [f for f in issues if not f.needs_confirmation]
        suggested = [f for f in issues if f.model_suggested]
        passive = len(issues) - len(confirmed) - len(suggested)
        out += ["## Summary", "",
                f"{len(issues)} finding(s) to work on ({len(confirmed)} reported by the tool, "
                f"{passive} passive candidate(s) not confirmed"
                + (f", {len(suggested)} suggested by the model, not confirmed" if suggested else "")
                + f") and {len(r.surface)} attack-surface fact(s).", ""]
        counts: dict[str, int] = {}
        for f in issues:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        if counts:
            out += ["| Severity | Findings |", "|---|---|"]
            for sev in SEVERITIES:
                if counts.get(sev):
                    out.append(f"| {self._SEV_EMOJI.get(sev, '')} {sev.capitalize()} | {counts[sev]} |")
            out.append("")

    def _issues(self, r: EngagementReport, out: list[str]) -> None:
        out += ["## Findings to work on", ""]
        issues = r.issues
        if not issues:
            out += ["None recorded.", ""]
            return
        for f in issues:
            emoji = self._SEV_EMOJI.get(f.severity, "")
            out += [f"### {emoji} {f.title}  `[{f.short_id}]`", "",
                    f"- **Severity:** {f.severity}" + (f" (CVSS {f.cvss_score})" if f.cvss_score else ""),
                    f"- **Where:** `{f.location}`",
                    f"- **Type:** `{f.type}` · **State:** {f.state}"]
            if f.cve_id:
                out.append(f"- **CVE:** {f.cve_id}")
            if f.model_suggested:
                hashes = f.evidence.get("cited_evidence") or {}
                out.append("- **Suggested by the model, not confirmed.** No tool run reported this; it is the "
                           "model's reading of the findings below. Verify it before reporting it.")
                out.append("- **Cites:** " + ", ".join(
                    f"`[{i[:8]}]`" + (f" (evidence sha256 `{str(hashes[i])[:16]}…`)" if hashes.get(i) else "")
                    for i in f.cited))
            elif f.needs_confirmation:
                out.append(f"- **Confidence:** {f.evidence.get('confidence', 'LOW')}: passive candidate from "
                           "captured traffic, **not confirmed**. Verify it before reporting it.")
            if not f.model_suggested:
                out.append(f"- **Found by:** `{f.producing_tool}`" + (f" {f.tool_version}" if f.tool_version else "")
                           + (f" ({f.capability})" if f.capability else ""))
            if f.recheck:
                opts = json.dumps(redact(f.recheck.get("options") or {}), default=str)
                out.append(f"- **Look again:** re-run `{f.recheck.get('capability') or f.recheck.get('tool')}` "
                           f"against `{f.recheck.get('target') or f.target}` with options `{opts[:300]}`; "
                           f"operation `{f.operation_id}`")
            if f.evidence_id:
                out.append(f"- **Evidence record:** `{f.evidence_id}` (sha256 `{f.evidence_hash[:16]}…`)")
            out += ["", f.description or "", ""]
            if f.evidence:
                blob = json.dumps(f.evidence, indent=2, default=str)
                if len(blob) > _EVIDENCE_CHARS:
                    blob = blob[:_EVIDENCE_CHARS] + "\n… truncated; the full evidence is in findings.json"
                out += ["```json", blob, "```", ""]

    def _surface(self, r: EngagementReport, out: list[str]) -> None:
        facts = r.surface
        out += ["## Attack surface", ""]
        if not facts:
            out += ["None recorded.", ""]
            return
        hosts: dict[str, list[ReportFinding]] = {}
        for f in facts:
            hosts.setdefault(self._host(f, r.target), []).append(f)
        for host in sorted(hosts):
            rows = hosts[host]
            out += [f"### {host}", ""]
            ports = sorted((f for f in rows if f.type in ("open_port", "service")), key=lambda f: f.port or 0)
            if ports:
                out += ["| Port | Protocol | Service | Version |", "|---|---|---|---|"]
                for f in ports:
                    ev = f.evidence
                    out.append(f"| {f.port or ev.get('port', '')} | {ev.get('protocol', '')} | "
                               f"{ev.get('service', '')} | {str(ev.get('version', '')).replace('|', '/')} |")
                out.append("")
            paths = sorted({(f":{f.port}" if f.port else "") + (f.path or f.evidence.get("path", "")) for f in rows
                            if f.type == "web_path"})
            if paths:
                out.append("Web paths: " + ", ".join(f"`{p}`" for p in paths))
                out.append("")
            forms = [f for f in rows if f.type in ("web_form", "web_param")]
            if forms:
                out.append("Forms and parameters:")
                for f in forms:
                    ev = f.evidence
                    out.append(f"- `{ev.get('method', 'GET')} {ev.get('url', f.location)}` "
                               f"params: {', '.join(map(str, ev.get('params', []))) or '-'}")
                out.append("")
            other = [f for f in rows if f.type not in ("open_port", "service", "web_path", "web_form", "web_param")]
            for f in other:
                out.append(f"- {f.type}: {f.title}")
            if other:
                out.append("")

    @staticmethod
    def _host(f: ReportFinding, default: str) -> str:
        """The host a surface fact belongs to: findings name it as a host, a URL, or not at all."""
        from urllib.parse import urlparse
        for candidate in (f.target, f.evidence.get("url"), f.evidence.get("ip")):
            if isinstance(candidate, str) and candidate:
                host = urlparse(candidate).hostname if "://" in candidate else candidate
                if host:
                    return host
        return default or "?"

    def _audit(self, r: EngagementReport, out: list[str]) -> None:
        if not r.audit:
            return
        health = r.audit.get("health", {})
        ver = r.audit.get("verification", {})
        out += ["## Audit", ""]
        if not r.audit_ok:
            out += ["**Audit trail is degraded or failed verification: do not treat this "
                    "engagement as fully audited.**", ""]
        out += [f"- Ledger health: {health.get('state', 'unknown')} "
                f"({health.get('failed_writes', 0)} failed writes, {health.get('buffered', 0)} buffered, "
                f"{health.get('dropped', 0)} dropped)",
                f"- Hash chain: {'verified' if ver.get('ok') else 'FAILED'} "
                f"({ver.get('records', 0)} records, {len(ver.get('errors', []))} errors)"]
        for e in ver.get("errors", [])[:10]:
            out.append(f"  - line {e.get('line')}: {e.get('kind')}: {e.get('message')}")
        out.append("")

    def _coverage(self, r: EngagementReport, out: list[str]) -> None:
        if r.coverage:
            out += ["## What ran", ""]
            if r.incomplete_coverage:
                out += ["**Coverage is incomplete: results above may be missing findings.**", ""]
            out += ["| Capability | Tool | Outcome | Operations ok / attempted | First error |",
                    "|---|---|---|---|---|"]
            for c in r.coverage:
                res = c.get("result", {})
                errs = res.get("errors") or []
                first = errs[0]["message"].replace("|", "/") if errs else ""
                out.append(f"| {c.get('capability')} | {c.get('tool')} | {res.get('outcome')} | "
                           f"{res.get('completed')}/{res.get('attempted')} | {first} |")
            out.append("")
        if r.tool_inventory:
            out += ["## Tool inventory", ""]
            for tool, installed in sorted(r.tool_inventory.items()):
                out.append(f"- {'✅' if installed else '❌'} `{tool}`")
            out.append("")
