import { InputRenderable, TextRenderable } from "@opentui/core"
import type { KeyEvent } from "@opentui/core"
import { Page } from "../page"
import { C } from "../theme"
import { bolded, dim, plain, styled, tableLines, type Column, type Line } from "../view"
import { budgetSummary, clampBudget, parseBudget, stepBudget, type ContextLimits } from "../context"

interface EngagementRow {
  engagement_id: string
  target: string
  runbook: string
  status: string
  outcome: string
  live: boolean
}

const FIELDS = [
  "target", "scope", "runbook", "goal", "no_llm", "workflow", "options", "knowledge", "adapters", "cookie", "context",
] as const
type Field = (typeof FIELDS)[number]

function statusColor(r: EngagementRow): string {
  if (r.outcome === "INCOMPLETE") return C.tertiary
  if (r.outcome === "failed" || /fail|abort|cancel/i.test(r.status)) return C.error
  if (r.status === "running") return C.info
  if (/complete/i.test(r.status)) return r.live && r.outcome === "complete" ? C.success : C.muted
  return C.muted
}

/** Scope & Engagements: the list, the selected engagement, the new-run form and a parsed scope preview. */
export class ScopePage extends Page {
  readonly id = "scope" as const
  readonly title = "Scope"
  rows: EngagementRow[] = []
  selected = 0
  private list: TextRenderable
  private detail: TextRenderable
  private preview: TextRenderable
  private heading: TextRenderable
  inputs = {} as Record<Field, InputRenderable>
  private focusedField: Field | null = null
  private runbooks: string[] = []
  private limits: ContextLimits | null = null
  private contextLine: TextRenderable
  private extLine: TextRenderable
  private adaptersLine: TextRenderable
  private extensions: { workflows: Array<{ id: string }>; knowledge: string[] } | null = null
  private adapters: Record<string, Array<{ tool_id: string; default: boolean }>> | null = null

  constructor(ctx: ConstructorParameters<typeof Page>[0]) {
    super(ctx)
    this.heading = this.text([], { height: 1, paddingX: 1 })
    const top = this.panel("ENGAGEMENTS", { flexGrow: 1, minHeight: 6 })
    this.list = this.text()
    top.add(this.list)
    this.detail = this.text([], { height: 1 })
    top.add(this.detail)

    const form = this.panel("NEW ENGAGEMENT · LAUNCH (n)", { height: 27, paddingX: 1 })
    this.adaptersLine = this.text([], { height: 1 })
    const placeholders: Record<Field, string> = {
      target: "http://localhost:32768",
      scope: "dvwa_scope.yaml",
      runbook: "full-pentest",
      goal: "optional goal",
      no_llm: "empty = LLM on; type yes to call no model",
      workflow: "optional workflow file, e.g. ~/.redops/workflows/web-recon.yaml",
      options: "optional workflow options, e.g. web_ports=80,443",
      knowledge: "optional knowledge packs, comma separated",
      adapters: "optional adapter pins, e.g. port_scan=naabu web_path_discovery=gobuster",
      cookie: "optional session cookie, e.g. PHPSESSID=...",
      context: "automatic (type tokens such as 24000 or 24k, up/down to slide)",
    }
    for (const f of FIELDS) {
      const input = new InputRenderable(this.ctx.renderer, {
        placeholder: placeholders[f],
        value: f === "runbook" ? "full-pentest" : "",
        width: "100%",
        backgroundColor: C.bgLowest,
        textColor: C.text,
        focusedBackgroundColor: C.selected,
      })
      input.on("enter", () => void this.submitField(f))
      this.inputs[f] = input
      const labels: Partial<Record<Field, string>> = {
        no_llm: "NO-LLM MODE (yes = call no model; runbook templates and the default planner order are used)",
        context: "CONTEXT SIZE (tokens of findings the model sees each step)",
        workflow: "WORKFLOW FILE (runs before the objectives)",
        options: "WORKFLOW OPTIONS (NAME=VALUE, separated by spaces)",
        knowledge: "KNOWLEDGE PACKS (notes the model is given)",
        adapters: "ADAPTER PINS (CAPABILITY=TOOL, separated by spaces)",
        cookie: "SESSION COOKIE (seeds exploitation/xss_exploitation; shown in clear text)",
      }
      form.add(this.text([[dim(labels[f] ?? f.toUpperCase())]], { height: 1 }))
      form.add(input)
      if (f === "adapters") form.add(this.adaptersLine)
    }
    this.extLine = this.text([], { height: 1 })
    form.add(this.extLine)
    this.contextLine = this.text([], { height: 1 })
    form.add(this.contextLine)
    this.inputs.context.on("input", () => this.drawContext())
    this.drawContext()
    this.preview = this.text()
    const previewPanel = this.panel("SCOPE FILE · PARSED", { height: 7, paddingX: 1 })
    previewPanel.add(this.preview)

    this.root.add(this.heading)
    this.root.add(top)
    this.root.add(form)
    this.root.add(previewPanel)
  }

  async refresh() {
    try {
      this.rows = await this.ctx.bridge.call<EngagementRow[]>("engagements")
      if (!this.runbooks.length) this.runbooks = (await this.ctx.bridge.call<any[]>("runbooks")).map((r) => r.id)
      if (!this.limits) {
        this.limits = await this.ctx.bridge.call<ContextLimits>("context_limits")
        this.drawContext()
      }
      if (!this.extensions) {
        this.extensions = await this.ctx.bridge.call("extensions")
        this.drawExtensions()
      }
      if (!this.adapters) {
        const a = await this.ctx.bridge.call<{ capabilities: Record<string, Array<{ tool_id: string; default: boolean }>> }>("adapters")
        this.adapters = a.capabilities
        this.drawAdapters()
      }
    } catch (e) {
      this.ctx.notify(`Cannot load engagements: ${(e as Error).message}`, "error")
    }
    this.selected = Math.min(this.selected, Math.max(0, this.rows.length - 1))
    this.draw()
  }

  private drawContext() {
    this.contextLine.content = styled([[dim(budgetSummary(this.inputs.context.value, this.limits))]])
  }

  private drawExtensions() {
    const e = this.extensions
    if (!e) return
    const wf = e.workflows.map((w) => w.id).join(", ") || "none installed"
    const kp = e.knowledge.join(", ") || "none"
    this.extLine.content = styled([[dim(`installed workflows: ${wf} · knowledge packs: ${kp}`)]])
  }

  /** What the adapters field may pin: only capabilities with more than one installed adapter. */
  private drawAdapters() {
    const a = this.adapters
    if (!a) return
    const caps = Object.keys(a)
    const text = caps.length
      ? caps.map((cap) => `${cap}: ${a[cap].map((t) => t.tool_id + (t.default ? " (default)" : "")).join(", ")}`).join(" · ")
      : "none (every capability has at most one installed adapter)"
    this.adaptersLine.content = styled([[dim(`adapters: ${text}`)]])
  }

  /** The slider: up/down moves the budget one step and writes it into the textbox. */
  private slide(dir: 1 | -1) {
    if (!this.limits) return
    let current: number | null = null
    try {
      current = parseBudget(this.inputs.context.value)
    } catch {}
    this.inputs.context.value = String(stepBudget(current, dir, this.limits))
    this.drawContext()
  }

  private draw() {
    const active = this.rows.filter((r) => r.status === "running").length
    this.heading.content = styled([
      [bolded("Scope & Engagements"), dim(`  ${this.rows.length} engagements · ${active} active`)],
    ])
    const cols: Column<EngagementRow>[] = [
      { label: "Engagement", width: 14, cell: (r) => ({ text: r.engagement_id }) },
      { label: "Target", width: "flex", cell: (r) => ({ text: r.target }) },
      { label: "Runbook", width: 16, cell: (r) => ({ text: r.runbook, color: C.muted }) },
      {
        label: "Status",
        width: 24,
        cell: (r) => ({ text: (r.status || "?").toUpperCase() + (r.outcome === "INCOMPLETE" ? " (INCOMPLETE)" : ""), color: statusColor(r) }),
      },
    ]
    const lines = this.rows.length
      ? tableLines(cols, this.rows, this.inner(), this.selected)
      : [[dim("  no engagements yet. Press n to start one.")] as Line]
    this.list.content = styled(lines)
    const sel = this.rows[this.selected]
    this.detail.content = styled([
      sel
        ? [dim("SELECTED "), plain(sel.engagement_id.toUpperCase(), C.primary), dim(`  ${sel.target} · ${sel.runbook}`)]
        : [dim("")],
    ])
  }

  selectedId(): string | undefined {
    return this.rows[this.selected]?.engagement_id
  }

  capturing() {
    return this.focusedField !== null
  }

  private focusField(f: Field | null) {
    if (this.focusedField) this.inputs[this.focusedField].blur()
    this.focusedField = f
    if (f) this.inputs[f].focus()
  }

  onCapturedKey(k: KeyEvent): boolean {
    if (k.name === "escape") {
      this.focusField(null)
      return true
    }
    if (this.focusedField === "context" && (k.name === "up" || k.name === "down")) {
      this.slide(k.name === "up" ? 1 : -1)
      return true
    }
    if (k.name === "tab" && this.focusedField) {
      const i = FIELDS.indexOf(this.focusedField)
      this.focusField(FIELDS[(i + (k.shift ? FIELDS.length - 1 : 1)) % FIELDS.length])
      return true
    }
    return false
  }

  /** Enter in a field: validate the scope file on the scope field, build the plan on the last. */
  private async submitField(f: Field) {
    if (f === "scope") await this.previewScope()
    if (f !== "context") {
      this.focusField(FIELDS[FIELDS.indexOf(f) + 1])
      return
    }
    await this.plan()
  }

  async previewScope(): Promise<boolean> {
    const path = this.inputs.scope.value.trim()
    if (!path) return false
    try {
      const s = await this.ctx.bridge.call<any>("scope_preview", { path })
      const list = (label: string, xs: unknown[]): Line[] =>
        xs.length ? [[dim(label), plain(" " + xs.map(String).join(", "))]] : []
      this.preview.content = styled([
        [dim(s.path.toUpperCase() + " · "), plain("PARSED", C.success)],
        ...list("domains:", s.domains),
        ...list("cidr_ranges:", s.cidr_ranges),
        ...list("allowed_ports:", s.allowed_ports),
        ...list("denied:", [...s.denied_domains, ...s.denied_cidr_ranges]),
        [dim(s.enforce_ports ? "port enforcement: on" : "port enforcement: off")],
      ])
      return true
    } catch (e) {
      this.preview.content = styled([[plain((e as Error).message, C.error)]])
      return false
    }
  }

  async plan() {
    const v = Object.fromEntries(FIELDS.map((f) => [f, this.inputs[f].value.trim()])) as Record<Field, string>
    if (!v.target || !v.scope) {
      this.ctx.notify("Target and scope file are required", "error")
      return
    }
    let context_budget: number | null
    try {
      context_budget = parseBudget(v.context)
    } catch (e) {
      this.ctx.notify((e as Error).message, "error")
      return
    }
    if (context_budget !== null && this.limits) context_budget = clampBudget(context_budget, this.limits)
    this.focusField(null)
    const extra: Record<string, unknown> = {}
    const noLlm = /^(y|yes|true|on|1)$/i.test(v.no_llm)
    if (v.no_llm && !noLlm && !/^(n|no|false|off|0)$/i.test(v.no_llm)) {
      this.ctx.notify("No-LLM mode: type yes or leave empty", "error")
      return
    }
    if (noLlm) extra.no_llm = true
    if (v.workflow) extra.workflow = v.workflow
    if (v.options) extra.workflow_options = v.options.split(/\s+/).filter(Boolean)
    const knowledge = v.knowledge.split(",").map((s) => s.trim()).filter(Boolean)
    if (knowledge.length) extra.knowledge = knowledge
    if (v.adapters) extra.tool_pins = v.adapters.split(/\s+/).filter(Boolean)
    if (v.cookie) extra.cookie = v.cookie
    await this.ctx.openPlan({
      target: v.target, scope: v.scope, runbook: v.runbook || "full-pentest", goal: v.goal, context_budget, ...extra,
    })
  }

  onKey(k: KeyEvent): boolean {
    switch (k.name) {
      case "up":
        this.selected = Math.max(0, this.selected - 1)
        this.draw()
        return true
      case "down":
        this.selected = Math.min(this.rows.length - 1, this.selected + 1)
        this.draw()
        return true
      case "return": {
        const id = this.selectedId()
        if (id) {
          this.ctx.select(id)
          this.ctx.navigate("cockpit")
        }
        return true
      }
      case "n":
        this.focusField("target")
        return true
      case "r":
        void this.refresh()
        return true
      case "v":
        void this.previewScope()
        return true
      case "p":
        void this.plan()
        return true
    }
    return false
  }

  keys(): Array<[string, string]> {
    return this.capturing()
      ? [["tab", "next field"], ["↑↓", "slide context size"], ["enter", "next / plan"], ["esc", "leave form"]]
      : [["↑↓", "move"], ["enter", "open"], ["n", "new run"], ["p", "plan form"], ["v", "validate scope"], ["r", "reload"]]
  }
}

