// Pure view-model helpers: no renderer, so they are unit-tested directly.
import { StyledText, bg, bold, fg } from "@opentui/core"
import type { TextChunk } from "@opentui/core"
import { C, LEVEL_COLOR, type Level } from "./theme"

export type Chunk = TextChunk
export type Line = Chunk[]

export const plain = (s: string, color: string = C.text): Chunk => fg(color)(s)
export const dim = (s: string): Chunk => fg(C.muted)(s)

/** Lines of chunks -> one StyledText. */
export function styled(lines: Line[]): StyledText {
  const out: Chunk[] = []
  lines.forEach((l, i) => {
    if (i) out.push(plain("\n"))
    out.push(...l)
  })
  return new StyledText(out.length ? out : [plain("")])
}

export function clip(s: string, width: number): string {
  if (width <= 0) return ""
  s = s.replace(/\s+/g, " ")
  return s.length <= width ? s : width > 1 ? s.slice(0, width - 1) + "…" : s.slice(0, width)
}

export const pad = (s: string, width: number) => clip(s, width).padEnd(width)

// ── status words ────────────────────────────────────────────────────────────

/** Task/phase kind -> colour. Only "ok" is green; partial/blocked are amber; the rest red. */
export function kindColor(kind: string): string {
  switch (kind) {
    case "ok":
      return C.success
    case "running":
      return C.info
    case "partial":
    case "blocked":
    case "skipped":
      return C.tertiary
    case "cancelled":
      return C.secondary
    default:
      return C.error
  }
}

export function severityColor(sev: string): string {
  switch (sev.toLowerCase()) {
    case "critical":
      return C.error
    case "high":
      return C.secondary
    case "medium":
      return C.tertiary
    case "low":
      return C.info
    default:
      return C.muted
  }
}

export const severityShort = (sev: string) =>
  ({ critical: "CRIT", high: "HIGH", medium: "MED", low: "LOW", info: "INFO" } as Record<string, string>)[
    sev.toLowerCase()
  ] ?? sev.toUpperCase().slice(0, 4)

export interface PhaseRow {
  phase: string
  state: string
  tasks: number
  incomplete: boolean
  problems: number
  started_at: string
  finished_at: string
}

/** A phase with failed/partial/blocked tasks is never labelled plain DONE. */
export function phaseLabel(p: PhaseRow): { text: string; color: string } {
  if (p.state === "DONE" && p.incomplete) return { text: `PARTIAL (${p.problems} issue${p.problems === 1 ? "" : "s"})`, color: C.tertiary }
  switch (p.state) {
    case "DONE":
      return { text: "DONE", color: C.success }
    case "RUNNING":
      return { text: "RUNNING", color: C.info }
    case "GATE":
      return { text: "GATE", color: C.secondary }
    case "DECLINED":
      return { text: "DECLINED", color: C.tertiary }
    case "SKIPPED":
      return { text: "SKIPPED", color: C.muted }
    case "UNKNOWN":
      return { text: "-", color: C.muted }
    default:
      return { text: "QUEUED", color: C.muted }
  }
}

export function phaseDuration(p: PhaseRow): string {
  if (!p.started_at || !p.finished_at) return "—"
  const s = Math.max(0, Math.round((Date.parse(p.finished_at) - Date.parse(p.started_at)) / 1000))
  return `${String(Math.floor(s / 60)).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`
}

/** A question the run is waiting on (a silent proxy capture): answered with one of ``options``. */
export interface Question {
  question_id: string
  kind: string
  reason: string
  detail: string
  options: string[]
  option_labels?: Record<string, string>
  capability: string
  target: string
}

/** A workflow the model proposed during the run: it cannot run until the operator installs it. */
export interface Proposal {
  proposal_id: string
  name: string
  sha256: string
  max_runs: number
  capabilities: string[]
  agents: number
}

/** Keys the Cockpit uses for each answer. ``s`` without ctrl (ctrl+s is steer). */
export const QUESTION_KEYS: Array<[string, string]> = [["w", "wait"], ["i", "import_har"], ["s", "skip"], ["a", "abort"]]

export interface Snapshot {
  engagement_id: string
  live: boolean
  status: string
  outcome: string
  reasons: string[]
  target: string
  runbook: string
  goal: string
  scope_path: string
  context_budget?: number | null
  no_llm?: boolean
  runbook_gates?: string[]
  report?: string
  report_md?: string
  report_error?: string
  phases: PhaseRow[]
  findings: Array<{ priority: number; severity: string; type: string; title: string; state: string; target: string }>
  severity_counts: Record<string, number>
  investigations: Array<{ finding: string; playbook: string; status: string; steps: string; awaiting: string }>
  gates: Array<{ phase: string; reason: string }>
  questions?: Question[]
  proposals?: Proposal[]
  tasks: Array<{ capability: string; label: string; kind: string; findings: string; ops: string; detail: string }>
  counts: Record<string, number>
  status_lines: string[]
  budget: any
  audit: { state: string; detail: string } | null
  approvals: Array<{ phase: string; decision: string; actor: string; at: string }>
  cancel_requested: string
  scope_denials: number
  events: number
  started_at?: string
  finished_at?: string
}

export interface Banner {
  text: string
  color: string
}

const BANNER_WIDTH = 110

/** Break text into lines of at most `width` characters, preferring spaces; later lines are indented. */
export function wrapText(text: string, width = BANNER_WIDTH): string[] {
  const lines: string[] = []
  let rest = text
  while (rest.length > width) {
    let cut = rest.lastIndexOf(" ", width)
    if (cut < width / 2) cut = width
    lines.push(rest.slice(0, cut).trimEnd())
    rest = "  " + rest.slice(cut).trimStart()
  }
  lines.push(rest)
  return lines
}

/** One banner line per reason (wrapped), so a long failure reason is never cut off at the screen edge. */
function reasonBanners(label: string, reasons: string[], color: string, out: Banner[]): void {
  const items = reasons.length ? reasons : [""]
  items.forEach((reason, i) => {
    const text = i === 0 ? `${label}: ${reason}` : `  ${reason}`
    for (const line of wrapText(text)) out.push({ text: line, color })
  })
}

/**
 * The headline verdict. A run that is not clean is never shown as complete:
 * INCOMPLETE, failed and degraded-audit states each get their own loud banner.
 */
export function banners(s: Snapshot): Banner[] {
  const out: Banner[] = []
  if (s.audit && s.audit.state === "degraded") out.push({ text: `AUDIT DEGRADED: ${s.audit.detail}`, color: C.error })
  if (s.budget?.halted) out.push({ text: `LLM BUDGET HALTED: ${s.budget.halt_reason}`, color: C.error })
  else if (s.budget?.warned) out.push({ text: "LLM budget warning threshold reached", color: C.tertiary })
  if (s.cancel_requested) out.push({ text: `CANCEL REQUESTED: ${s.cancel_requested}`, color: C.secondary })
  if (s.outcome === "INCOMPLETE") reasonBanners("INCOMPLETE", s.reasons, C.tertiary, out)
  else if (s.outcome === "failed") reasonBanners("RUN FAILED", s.reasons, C.error, out)
  else if (s.outcome === "complete") out.push({ text: "complete: nothing partial, failed, cancelled or unaudited", color: C.success })
  else if (s.live && s.status === "running") out.push({ text: "running", color: C.info })
  return out
}

export interface AuditInfo {
  path: string
  verification: { ok: boolean; records: number; legacy_lines: number; errors: any[]; head_checked: boolean; missing?: boolean }
  health: { state: string; detail?: string; last_error?: string; failed_writes?: number; buffered?: number; dropped?: number } | null
  approvals: Array<{ phase: string; decision: string; actor: string; at: string; task_ids?: string[]; capabilities?: string[] }>
  summary_audit: any
}

/** Footer badge: verified only when the chain verifies AND the writer is healthy. */
export function ledgerBadge(a: AuditInfo | null): Banner {
  if (!a) return { text: "ledger: unknown", color: C.muted }
  if (a.health && a.health.state === "degraded") return { text: "ledger: DEGRADED", color: C.error }
  if (!a.verification.ok) return { text: `ledger: FAILED verification (${a.verification.errors.length})`, color: C.error }
  if (a.verification.missing) return { text: "ledger: empty", color: C.muted }
  return { text: "ledger: verified", color: C.success }
}

export interface StreamEvent {
  seq: number
  at: string
  tag: string
  level: Level
  text: string
}

export const clock = (iso: string) => (iso.length >= 19 ? iso.slice(11, 19) : iso || "--:--:--")

export function eventLine(e: StreamEvent, width: number): Line {
  const tag = `[${e.tag}]`
  const color = LEVEL_COLOR[e.level] ?? C.info
  return [dim(clock(e.at) + " "), fg(color)(tag.padEnd(15)), plain(clip(e.text, Math.max(10, width - 27)))]
}

// ── tables ──────────────────────────────────────────────────────────────────

export interface Column<T> {
  label: string
  width: number | "flex"
  cell: (row: T) => { text: string; color?: string }
}

/** Header + rows as styled lines. The selected row is highlighted and prefixed with ▶. */
export function tableLines<T>(cols: Column<T>[], rows: T[], width: number, selected = -1): Line[] {
  const fixed = cols.reduce((n, c) => n + (c.width === "flex" ? 0 : c.width + 1), 2)
  const flex = Math.max(8, width - fixed)
  const w = (c: Column<T>) => (c.width === "flex" ? flex : c.width)
  const header: Line = [dim("  " + cols.map((c) => pad(c.label.toUpperCase(), w(c))).join(" "))]
  const body = rows.map((r, i) => {
    const sel = i === selected
    const line: Line = [sel ? fg(C.primary)("▶ ") : plain("  ")]
    cols.forEach((c, j) => {
      const cell = c.cell(r)
      const chunk = fg(cell.color ?? C.text)(pad(cell.text, w(c)) + (j < cols.length - 1 ? " " : ""))
      line.push(sel ? bg(C.selected)(chunk) : chunk)
    })
    return line
  })
  return [header, ...body]
}

export const bolded = (s: string, color: string = C.text): Chunk => bold(fg(color)(s))

// ── findings page ───────────────────────────────────────────────────────────

export interface FindingRow {
  id: string
  short_id: string
  title: string
  severity: string
  type: string
  group: "issue" | "surface"
  confirmed: boolean
  target: string
  port: number | null
  path: string
  location: string
  state: string
  cvss_score: number
  cve_id: string
  description: string
  producing_tool: string
  tool_version: string
  capability: string
  operation_id: string
  evidence_id: string
  evidence_hash: string
  evidence_text: string
  evidence_truncated: boolean
  recheck: { tool?: string; capability?: string; target?: string; options?: Record<string, unknown> }
}

export interface FindingsInfo {
  engagement_id: string
  issues: FindingRow[]
  surface: FindingRow[]
  run: { status?: string; verdict?: string; llm_enabled?: boolean }
  not_covered: string[]
  dir: string
}

export type FindingsView = "issues" | "surface"

/** What a row is labelled with: an unconfirmed passive candidate never looks like a confirmed finding. */
export function confidenceLabel(f: FindingRow): { text: string; color: string } {
  if (f.group === "surface") return { text: "fact", color: C.muted }
  return f.confirmed ? { text: "reported", color: C.success } : { text: "UNCONFIRMED", color: C.tertiary }
}

export const findingColumns: Column<FindingRow>[] = [
  { label: "Sev", width: 5, cell: (r) => ({ text: severityShort(r.severity), color: severityColor(r.severity) }) },
  { label: "Status", width: 11, cell: (r) => confidenceLabel(r) },
  { label: "Type", width: 20, cell: (r) => ({ text: r.type, color: C.muted }) },
  { label: "Where", width: 28, cell: (r) => ({ text: r.location }) },
  { label: "Title", width: "flex", cell: (r) => ({ text: r.title }) },
]

/** The detail pane for one finding: what it is, where, who found it, how to look again, the evidence. */
export function findingDetail(f: FindingRow, width: number): Line[] {
  const out: Line[] = [
    [bolded(f.title, severityColor(f.severity)), dim(`  [${f.short_id}]`)],
    [dim("severity  "), plain(f.severity + (f.cvss_score ? ` (CVSS ${f.cvss_score})` : "")), dim("   state  "), plain(f.state),
     dim("   "), bolded(confidenceLabel(f).text, confidenceLabel(f).color)],
    [dim("where     "), plain(f.location)],
    [dim("found by  "), plain(`${f.producing_tool}${f.tool_version ? " " + f.tool_version : ""}${f.capability ? ` (${f.capability})` : ""}`)],
  ]
  if (f.cve_id) out.push([dim("cve       "), plain(f.cve_id)])
  if (f.recheck?.capability || f.recheck?.tool) {
    const opts = JSON.stringify(f.recheck.options ?? {})
    out.push([dim("again     "), plain(clip(`re-run ${f.recheck.capability || f.recheck.tool} on ${f.recheck.target || f.target} with ${opts}`, width - 11))])
  }
  if (f.operation_id) out.push([dim("operation "), plain(f.operation_id)])
  if (f.evidence_id) out.push([dim("evidence  "), plain(`${f.evidence_id} sha256 ${f.evidence_hash.slice(0, 16)}…`)])
  if (!f.confirmed && f.group === "issue") {
    out.push([plain("passive candidate from captured traffic: verify it before reporting it", C.tertiary)])
  }
  if (f.description) {
    out.push([plain("")])
    for (const l of wrapText(f.description, Math.max(30, width))) out.push([plain(l)])
  }
  if (f.evidence_text) {
    out.push([plain("")])
    for (const l of f.evidence_text.split("\n")) out.push([dim(clip(l, width))])
    if (f.evidence_truncated) out.push([dim("… truncated here; the full evidence is in findings.json (e exports it)")])
  }
  return out
}
