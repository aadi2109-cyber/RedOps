import { InputRenderable, TextRenderable } from "@opentui/core"
import type { KeyEvent } from "@opentui/core"
import { Page } from "../page"
import { C } from "../theme"
import { bolded, dim, plain, styled, tableLines, type Column, type Line } from "../view"

interface EngagementRow {
  engagement_id: string
  target: string
  runbook: string
  status: string
  outcome: string
  live: boolean
}

const FIELDS = ["target", "scope", "runbook", "goal"] as const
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

  constructor(ctx: ConstructorParameters<typeof Page>[0]) {
    super(ctx)
    this.heading = this.text([], { height: 1, paddingX: 1 })
    const top = this.panel("ENGAGEMENTS", { flexGrow: 1, minHeight: 6 })
    this.list = this.text()
    top.add(this.list)
    this.detail = this.text([], { height: 1 })
    top.add(this.detail)

    const form = this.panel("NEW ENGAGEMENT · LAUNCH (n)", { height: 10, paddingX: 1 })
    const placeholders: Record<Field, string> = {
      target: "http://localhost:32768",
      scope: "dvwa_scope.yaml",
      runbook: "full-pentest",
      goal: "optional goal",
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
      form.add(this.text([[dim(f.toUpperCase())]], { height: 1 }))
      form.add(input)
    }
    this.preview = this.text()
    const previewPanel = this.panel("SCOPE FILE · PARSED", { height: 8, paddingX: 1 })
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
    } catch (e) {
      this.ctx.notify(`Cannot load engagements: ${(e as Error).message}`, "error")
    }
    this.selected = Math.min(this.selected, Math.max(0, this.rows.length - 1))
    this.draw()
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
    if (f !== "goal") {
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
    this.focusField(null)
    await this.ctx.openPlan({ target: v.target, scope: v.scope, runbook: v.runbook || "full-pentest", goal: v.goal })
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
      ? [["tab", "next field"], ["enter", "next / plan"], ["esc", "leave form"]]
      : [["↑↓", "move"], ["enter", "open"], ["n", "new run"], ["p", "plan form"], ["v", "validate scope"], ["r", "reload"]]
  }
}

