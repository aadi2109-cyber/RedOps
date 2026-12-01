import { TextRenderable } from "@opentui/core"
import type { KeyEvent } from "@opentui/core"
import { Page } from "../page"
import { C } from "../theme"
import { bolded, dim, ledgerBadge, plain, styled, tableLines, type AuditInfo, type Column, type Line } from "../view"

export class AuditPage extends Page {
  readonly id = "audit" as const
  readonly title = "Audit"
  info: AuditInfo | null = null
  private head: TextRenderable
  private verify: TextRenderable
  private approvals: TextRenderable

  constructor(ctx: ConstructorParameters<typeof Page>[0]) {
    super(ctx)
    this.head = this.text([], { height: 1, paddingX: 1 })
    const v = this.panel("LEDGER VERIFICATION & AUDIT HEALTH", { height: 12, paddingX: 1 })
    this.verify = this.text()
    v.add(this.verify)
    const a = this.panel("APPROVAL RECORDS", { flexGrow: 1 })
    this.approvals = this.text()
    a.add(this.approvals)
    this.root.add(this.head)
    this.root.add(v)
    this.root.add(a)
  }

  async refresh() {
    try {
      this.info = await this.ctx.bridge.call<AuditInfo>("audit", { engagement_id: this.ctx.engagementId })
    } catch (e) {
      this.ctx.notify(`Audit failed: ${(e as Error).message}`, "error")
    }
    this.draw()
  }

  private draw() {
    const a = this.info
    this.head.content = styled([[bolded("Audit"), dim(this.ctx.engagementId ? ` › ${this.ctx.engagementId}` : "  ledger only (no engagement selected)")]])
    if (!a) return
    const badge = ledgerBadge(a)
    const v = a.verification
    const lines: Line[] = [
      [dim("ledger   "), plain(a.path)],
      [dim("status   "), bolded(badge.text, badge.color)],
      [dim("records  "), plain(`${v.records} verified · ${v.legacy_lines} legacy · head ${v.head_checked ? "checked" : "not checked"}`)],
    ]
    for (const e of v.errors.slice(0, 4)) lines.push([plain("  ✗ " + JSON.stringify(e).slice(0, 120), C.error)])
    if (a.health) {
      const h = a.health
      lines.push([dim("writer   "), h.state === "degraded" ? bolded(`DEGRADED: ${h.detail ?? ""}`, C.error) : plain("ok", C.success)])
    } else {
      lines.push([dim("writer   "), dim("not observed in this session")])
    }
    if (a.summary_audit?.health) {
      const h = a.summary_audit.health
      lines.push([dim("at end    "), plain(`${h.state} · failed writes ${h.failed_writes ?? 0} · dropped ${h.dropped ?? 0}`, h.state === "ok" ? C.text : C.error)])
    }
    this.verify.content = styled(lines)
    const cols: Column<AuditInfo["approvals"][number]>[] = [
      { label: "Time", width: 8, cell: (r) => ({ text: r.at.slice(11, 19), color: C.muted }) },
      { label: "Phase", width: 18, cell: (r) => ({ text: r.phase }) },
      { label: "Decision", width: 10, cell: (r) => ({ text: r.decision.toUpperCase(), color: r.decision === "approved" ? C.success : C.tertiary }) },
      { label: "Actor", width: 16, cell: (r) => ({ text: r.actor }) },
      { label: "Capabilities", width: "flex", cell: (r) => ({ text: (r.capabilities ?? []).join(", "), color: C.muted }) },
    ]
    this.approvals.content = styled(
      a.approvals.length ? tableLines(cols, a.approvals, this.inner()) : [[dim("  no approval decisions in this session")]],
    )
  }

  onKey(k: KeyEvent): boolean {
    if (k.name === "r") {
      void this.refresh()
      return true
    }
    return false
  }

  keys(): Array<[string, string]> {
    return [["r", "re-verify ledger"]]
  }
}
