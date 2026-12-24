import { TextRenderable } from "@opentui/core"
import type { KeyEvent } from "@opentui/core"
import { Page } from "../page"
import { C } from "../theme"
import {
  bolded, dim, findingColumns, findingDetail, plain, styled, tableLines,
  type FindingRow, type FindingsInfo, type FindingsView, type Line,
} from "../view"

const REFRESH_MS = 4000

/**
 * Findings: what a tester picking this engagement up would read. Issues to work on (reported ones
 * first, unconfirmed passive candidates labelled) or the plain attack-surface facts, with the
 * selected finding's evidence and how to look again. `e` writes report.md + findings.json.
 */
export class FindingsPage extends Page {
  readonly id = "findings" as const
  readonly title = "Findings"
  info: FindingsInfo | null = null
  view: FindingsView = "issues"
  selected = 0
  private head: TextRenderable
  private gaps: TextRenderable
  private list: TextRenderable
  private detail: TextRenderable
  private fetchedAt = 0
  private fetchedFor = ""

  constructor(ctx: ConstructorParameters<typeof Page>[0]) {
    super(ctx)
    this.head = this.text([], { height: 1, paddingX: 1 })
    this.gaps = this.text([], { paddingX: 1 })
    const top = this.panel("FINDINGS", { flexGrow: 1, minHeight: 6 })
    this.list = this.text()
    top.add(this.list)
    const bottom = this.panel("DETAIL", { flexGrow: 1, minHeight: 8, paddingX: 1 })
    this.detail = this.text()
    bottom.add(this.detail)
    this.root.add(this.head)
    this.root.add(this.gaps)
    this.root.add(top)
    this.root.add(bottom)
  }

  rows(): FindingRow[] {
    return this.info ? (this.view === "issues" ? this.info.issues : this.info.surface) : []
  }

  async refresh(force = false) {
    const eid = this.ctx.engagementId
    if (!eid) {
      this.info = null
      this.draw()
      return
    }
    // The shell refreshes the current page every second; the findings do not change that fast.
    if (!force && eid === this.fetchedFor && Date.now() - this.fetchedAt < REFRESH_MS) return
    try {
      this.info = await this.ctx.bridge.call<FindingsInfo>("findings", { engagement_id: eid })
      this.fetchedAt = Date.now()
      this.fetchedFor = eid
      this.selected = Math.min(this.selected, Math.max(0, this.rows().length - 1))
    } catch (e) {
      this.ctx.notify(`Findings failed: ${(e as Error).message}`, "error")
    }
    this.draw()
  }

  private draw() {
    const info = this.info
    if (!this.ctx.engagementId || !info) {
      this.head.content = styled([[bolded("Findings"), dim("  no engagement selected: open one from Scope (3)")]])
      this.gaps.content = styled([])
      this.list.content = this.detail.content = styled([])
      return
    }
    const mode = (v: FindingsView, label: string, n: number) =>
      this.view === v ? bolded(`[${label} ${n}]`, C.primary) : dim(` ${label} ${n} `)
    const run = info.run
    this.head.content = styled([[
      bolded("Findings"), dim(` › ${info.engagement_id}  `),
      mode("issues", "to work on", info.issues.length), plain(" "), mode("surface", "attack surface", info.surface.length),
      run.verdict ? dim(`   run: ${run.verdict}`) : plain(""),
      run.llm_enabled === false ? dim("   LLM off") : plain(""),
    ]])
    const gapLines: Line[] = info.not_covered.length
      ? [[plain(`NOT COVERED (${info.not_covered.length}): `, C.tertiary), dim(info.not_covered.slice(0, 3).join("; ") + (info.not_covered.length > 3 ? "; …" : ""))]]
      : []
    this.gaps.content = styled(gapLines)
    this.gaps.height = gapLines.length

    const rows = this.rows()
    const visible = Math.max(4, Math.floor(this.ctx.renderer.height * 0.35))
    const start = Math.max(0, Math.min(this.selected - Math.floor(visible / 2), Math.max(0, rows.length - visible)))
    const window = rows.slice(start, start + visible)
    this.list.content = styled(
      rows.length
        ? tableLines(findingColumns, window, this.inner(), this.selected - start)
        : [[dim(this.view === "issues" ? "  no findings to work on yet" : "  no attack-surface facts yet")]],
    )
    const sel = rows[this.selected]
    this.detail.content = styled(sel ? findingDetail(sel, this.inner() - 2) : [[dim("nothing selected")]])
  }

  private async exportReport() {
    const eid = this.ctx.engagementId
    if (!eid) return this.ctx.notify("Select an engagement first (3)", "warn")
    try {
      const r = await this.ctx.bridge.call<{ dir: string; report: string; issues: number; surface: number }>("export", { engagement_id: eid })
      this.ctx.notify(`Exported ${r.issues} finding(s) and ${r.surface} surface fact(s): ${r.report}`)
    } catch (e) {
      this.ctx.notify(`Export failed: ${(e as Error).message}`, "error")
    }
  }

  onKey(k: KeyEvent): boolean {
    const n = this.rows().length
    switch (k.name) {
      case "down":
      case "j":
        this.selected = Math.min(this.selected + 1, Math.max(0, n - 1))
        break
      case "up":
      case "k":
        this.selected = Math.max(0, this.selected - 1)
        break
      case "tab":
        this.view = this.view === "issues" ? "surface" : "issues"
        this.selected = 0
        break
      case "r":
        void this.refresh(true)
        return true
      case "e":
        void this.exportReport()
        return true
      default:
        return false
    }
    this.draw()
    return true
  }

  keys(): Array<[string, string]> {
    return [["↑↓", "select"], ["tab", "issues / surface"], ["e", "export report"], ["r", "refresh"]]
  }
}
