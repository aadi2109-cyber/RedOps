import type { Bridge, PushHandler } from "../src/protocol"
import type { Snapshot } from "../src/view"

export type Handler = (params: any) => any

/** In-memory bridge: records every call so tests can assert what the UI asked Python to do. */
export class FakeBridge implements Bridge {
  calls: Array<{ method: string; params: any }> = []
  handlers: Record<string, Handler> = {}
  pushes: PushHandler[] = []
  exits: Array<(r: string) => void> = []
  closed = false

  async call(method: string, params: any = {}) {
    this.calls.push({ method, params })
    const h = this.handlers[method]
    if (!h) throw new Error(`no fake handler for ${method}`)
    return h(params)
  }
  onPush(h: PushHandler) {
    this.pushes.push(h)
  }
  onExit(h: (r: string) => void) {
    this.exits.push(h)
  }
  close() {
    this.closed = true
  }
  push(name: string, data: any) {
    for (const h of this.pushes) h(name, data)
  }
  called(method: string) {
    return this.calls.filter((c) => c.method === method)
  }
}

export const phase = (p: string, state: string, extra: Record<string, unknown> = {}) => ({
  phase: p, state, tasks: 1, incomplete: false, problems: 0, started_at: "", finished_at: "", ...extra,
})

export function snapshot(over: Partial<Snapshot> = {}): Snapshot {
  return {
    engagement_id: "eng-1", live: true, status: "running", outcome: "", reasons: [],
    target: "http://localhost:32768", runbook: "full-pentest", goal: "get admin", scope_path: "scope.yaml",
    phases: [phase("recon", "DONE"), phase("scanning", "DONE"), phase("exploitation", "GATE")],
    findings: [{ priority: 0.94, severity: "critical", type: "jwt", title: "JWT alg:none admin bypass", state: "observed", target: "/admin" }],
    severity_counts: { critical: 1 }, investigations: [], gates: [], tasks: [], counts: { ok: 2 },
    status_lines: [], budget: { spent_usd: 0, calls: 0, halted: false, warned: false, halt_reason: "" },
    audit: { state: "ok", detail: "" }, approvals: [], cancel_requested: "", scope_denials: 0, events: 12,
    ...over,
  } as Snapshot
}

export const auditOk = {
  path: "/tmp/op.jsonl",
  verification: { ok: true, records: 10, legacy_lines: 0, errors: [], head_checked: true },
  health: { state: "ok" }, approvals: [], summary_audit: null,
}

export function planInfo(over: Record<string, unknown> = {}) {
  return {
    text: "ENGAGEMENT PLAN  target=app.test (domain)  runbook=full-pentest\n  This plan sends traffic to the target. Explicit confirmation required.",
    digest: "abcdef0123456789", requires_confirmation: true, target_in_scope: true, plan: {}, ...over,
  }
}

export const findingRow = (over: Record<string, unknown> = {}) => ({
  id: "f-0001-aaaa", short_id: "f-0001-a", title: "Reflected XSS in q", severity: "high", type: "vulnerability",
  group: "issue", confirmed: true, target: "10.0.0.5", port: 8080, path: "/search", location: "10.0.0.5:8080/search",
  state: "observed", cvss_score: 6.1, cve_id: "", description: "The q parameter is reflected without escaping.",
  producing_tool: "owasp_checker", tool_version: "builtin-1.0", capability: "web_vuln_scan", operation_id: "op-1",
  evidence_id: "ev-1", evidence_hash: "ab".repeat(32), evidence_text: '{\n  "param": "q",\n  "payload": "<x>"\n}',
  evidence_truncated: false,
  recheck: { tool: "owasp_checker", capability: "web_vuln_scan", target: "10.0.0.5", options: { ports: [8080] } },
  ...over,
})

export function findingsInfo(over: Record<string, unknown> = {}) {
  return {
    engagement_id: "eng-1",
    issues: [
      findingRow(),
      findingRow({ id: "f-0002", short_id: "f-0002", title: "Possible IDOR on /orders", severity: "medium",
        type: "idor_candidate", confirmed: false, location: "10.0.0.5:8080/orders", evidence_text: '{"needs_confirmation": true}' }),
    ],
    surface: [
      findingRow({ id: "f-0003", short_id: "f-0003", title: "10.0.0.5:22/tcp (ssh)", severity: "info", type: "open_port",
        group: "surface", location: "10.0.0.5:22", producing_tool: "nmap", recheck: {}, evidence_text: "" }),
    ],
    run: { status: "partial", verdict: "INCOMPLETE", llm_enabled: false },
    not_covered: ["vuln_scan did not run (no installed tool provides it)", "nuclei is not installed here"],
    dir: "engagements/eng-1",
    ...over,
  }
}

export const contextLimits = {
  model: "claude-sonnet-4-6", window: 1_000_000, window_source: "table", floor: 2000, ceiling: 880_000, default: 32_000,
}

export function baseBridge(): FakeBridge {
  const b = new FakeBridge()
  b.handlers.engagements = () => [
    { engagement_id: "eng-1", target: "http://localhost:32768", runbook: "full-pentest", status: "running", outcome: "", live: true },
    { engagement_id: "eng-0", target: "http://127.0.0.1:8080", runbook: "recon-surface", status: "complete", outcome: "", live: false },
  ]
  b.handlers.runbooks = () => [{ id: "full-pentest" }]
  b.handlers.context_limits = () => contextLimits
  b.handlers.extensions = () => ({
    workflows: [{ id: "web-recon", name: "Web recon", source: "~/.redops/workflows/web-recon.yaml" }], workflow_errors: [],
    knowledge: ["sqli"], knowledge_errors: [],
  })
  b.handlers.adapters = () => ({
    capabilities: {
      port_scan: [{ tool_id: "rustscan", default: true }, { tool_id: "naabu", default: false }],
    },
  })
  b.handlers.audit = () => auditOk
  b.handlers.findings = () => findingsInfo()
  b.handlers.export = () => ({ dir: "engagements/eng-1", report: "engagements/eng-1/report.md", findings: "engagements/eng-1/findings.json", issues: 2, surface: 1, total: 3 })
  b.handlers.snapshot = () => snapshot()
  b.handlers.stream = () => ({ live: true, seq: 0, events: [] })
  b.handlers.scope_preview = () => ({
    path: "scope.yaml", text: "domains:\n- localhost\n", domains: ["localhost"], cidr_ranges: ["127.0.0.0/8"],
    allowed_ports: [32768], denied_domains: [], denied_cidr_ranges: [], enforce_ports: true,
  })
  return b
}
