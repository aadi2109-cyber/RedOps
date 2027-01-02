import { InputRenderable, TextRenderable, BoxRenderable } from "@opentui/core"
import type { KeyEvent } from "@opentui/core"
import { Page } from "../page"
import { C } from "../theme"
import {
  banners, bolded, clip, dim, kindColor, phaseDuration, phaseLabel, plain, severityColor, severityShort, styled,
  tableLines, QUESTION_KEYS, type Column, type Line, type Snapshot,
} from "../view"
import { fg } from "@opentui/core"
import { clampBudget, fmtTokens, parseBudget, stepBudget, type ContextLimits } from "../context"

export class CockpitPage extends Page {
  readonly id = "cockpit" as const
  readonly title = "Cockpit"
  snap: Snapshot | null = null
  gateIndex = 0
  private head: TextRenderable
  private banner: TextRenderable
  private tiles: TextRenderable[] = []
  private chain: TextRenderable
  private gates: TextRenderable
  private steer: InputRenderable
  private findings: TextRenderable
  private log: TextRenderable
  private steering = false
  /** True while the input holds a HAR path for the pending question, not a steer directive. */
  private harEntry = false
  /** True while the input holds the new context size (tokens), changed with up/down or typed. */
  private budgetEntry = false
  private limits: ContextLimits | null = null

  constructor(ctx: ConstructorParameters<typeof Page>[0]) {
    super(ctx)
    this.head = this.text([], { height: 1, paddingX: 1 })
    this.banner = this.text([], { paddingX: 1 })
    const tileRow = new BoxRenderable(ctx.renderer, { flexDirection: "row", height: 5, width: "100%" })
    for (const title of ["TASKS", "KILL CHAIN", "FINDINGS", "AUDIT"]) {
      const box = this.panel(title, { flexGrow: 1, paddingX: 1 })
      const t = this.text()
      box.add(t)
      this.tiles.push(t)
      tileRow.add(box)
    }
    const mid = new BoxRenderable(ctx.renderer, { flexDirection: "row", flexGrow: 2, width: "100%", minHeight: 10 })
    const chainBox = this.panel("KILL CHAIN PIPELINE", { flexGrow: 3 })
    this.chain = this.text()
    chainBox.add(this.chain)
    const gateBox = this.panel("PENDING GATES, QUESTIONS & STEERING", { flexGrow: 2, paddingX: 1 })
    this.gates = this.text()
    gateBox.add(this.gates)
    this.steer = new InputRenderable(ctx.renderer, {
      placeholder: "next step override (ctrl+s)",
      width: "100%",
      backgroundColor: C.bgLowest,
      focusedBackgroundColor: C.selected,
    })
    this.steer.on("enter", () => void (this.harEntry ? this.sendHar() : this.budgetEntry ? this.sendBudget() : this.sendSteer()))
    gateBox.add(this.steer)
    mid.add(chainBox)
    mid.add(gateBox)
    const low = new BoxRenderable(ctx.renderer, { flexDirection: "row", flexGrow: 2, width: "100%", minHeight: 8 })
    const fBox = this.panel("FINDINGS BY PRIORITY · TRUST-SCORED", { flexGrow: 3 })
    this.findings = this.text()
    fBox.add(this.findings)
    const lBox = this.panel("INVESTIGATIONS & OPERATOR LOG", { flexGrow: 2 })
    this.log = this.text()
    lBox.add(this.log)
    low.add(fBox)
    low.add(lBox)
    this.root.add(this.head)
    this.root.add(this.banner)
    this.root.add(tileRow)
    this.root.add(mid)
    this.root.add(low)
  }

  async refresh() {
    const id = this.ctx.engagementId
    if (!id) {
      this.snap = null
      this.draw()
      return
    }
    try {
      this.snap = await this.ctx.bridge.call<Snapshot>("snapshot", { engagement_id: id })
      let ev: any = null
      try {
        ev = await this.ctx.bridge.call("stream", { engagement_id: id, limit: 8 })
      } catch {}
      this.recent = ev?.events ?? []
      if (!this.limits) {
        try {
          this.limits = await this.ctx.bridge.call<ContextLimits>("context_limits")
        } catch {}
      }
    } catch (e) {
      this.ctx.notify(`Snapshot failed: ${(e as Error).message}`, "error")
    }
    this.draw()
  }

  recent: Array<{ at: string; tag: string; text: string; level: string }> = []

  private draw() {
    const s = this.snap
    if (!s) {
      this.head.content = styled([[bolded("Operator Cockpit"), dim("  no engagement selected: open one from Scope (3), or start a new run")]])
      this.banner.content = styled([])
      for (const t of this.tiles) t.content = styled([])
      this.chain.content = this.gates.content = this.findings.content = this.log.content = styled([])
      return
    }
    this.head.content = styled([
      [bolded("Operator Cockpit"), dim(` › ${s.target} · ${s.engagement_id}`), s.goal ? dim(` · Goal: ${clip(s.goal, 60)}`) : plain(""),
       dim(` · Context: ${s.context_budget ? fmtTokens(s.context_budget) : "auto"}`),
       s.no_llm ? bolded("  · LLM: OFF", C.tertiary) : plain("")],
    ])
    const bannerLines: Line[] = banners(s).map((b) => [bolded(b.text, b.color)])
    if (s.report_md || s.report) bannerLines.push([dim("report: "), plain(s.report_md || s.report || ""), dim("   (5 Findings · e exports)")])
    else if (s.report_error) bannerLines.push([plain(`REPORT NOT WRITTEN: ${s.report_error}`, C.error)])
    this.banner.content = styled(bannerLines)

    const total = Object.values(s.counts).reduce((n, v) => n + v, 0)
    const bad = total - (s.counts.ok ?? 0) - (s.counts.running ?? 0)
    const phases = s.phases
    const done = phases.filter((p) => p.state === "DONE").length
    const crit = (s.severity_counts.critical ?? 0)
    const high = (s.severity_counts.high ?? 0)
    const med = (s.severity_counts.medium ?? 0)
    const verdictColor = bad ? C.tertiary : C.success
    this.tiles[0].content = styled([
      [bolded(String(total))],
      [fg(verdictColor)(bad ? `${bad} not clean` : "all clean"), dim(` · ${s.counts.running ?? 0} running`)],
    ])
    this.tiles[1].content = styled([
      [bolded(`${done} / ${phases.length}`)],
      [dim(phases.length ? `${Math.round((100 * done) / phases.length)}%` : "")],
    ])
    this.tiles[2].content = styled([
      [bolded(String(s.findings.length))],
      [dim(`${crit} crit · ${high} high · ${med} medium`)],
    ])
    this.tiles[3].content = styled([
      [bolded(String(s.events))],
      [s.audit?.state === "degraded" ? plain("DEGRADED", C.error) : dim(`${s.scope_denials} scope violations`)],
    ])

    const w = this.inner(0.6)
    const cols: Column<(typeof phases)[number] & { n: number }>[] = [
      { label: "#", width: 3, cell: (p) => ({ text: String(p.n).padStart(2, "0") }) },
      { label: "Stage", width: "flex", cell: (p) => ({ text: p.phase }) },
      { label: "Time", width: 6, cell: (p) => ({ text: phaseDuration(p), color: C.muted }) },
      { label: "State", width: 20, cell: (p) => ({ text: phaseLabel(p).text, color: phaseLabel(p).color }) },
    ]
    const current = phases.findIndex((p) => p.state === "RUNNING" || p.state === "GATE")
    this.chain.content = styled(
      tableLines(cols, phases.map((p, i) => ({ ...p, n: i + 1 })), w, current),
    )

    this.drawGates(s)

    const fw = this.inner(0.6)
    const fcols: Column<Snapshot["findings"][number]>[] = [
      { label: "Prio", width: 5, cell: (f) => ({ text: f.priority.toFixed(3) }) },
      { label: "Sev", width: 5, cell: (f) => ({ text: severityShort(f.severity), color: severityColor(f.severity) }) },
      { label: "Finding", width: "flex", cell: (f) => ({ text: f.title }) },
      { label: "State", width: 12, cell: (f) => ({ text: f.state, color: f.state === "observed" ? C.muted : C.success }) },
    ]
    this.findings.content = styled(
      s.findings.length ? tableLines(fcols, s.findings.slice(0, 12), fw) : [[dim("  no findings yet")]],
    )

    const lw = this.inner(0.4)
    const lines: Line[] = []
    for (const g of s.gates) lines.push([plain("[GATE:PENDING] ", C.secondary), plain(clip(`${g.phase} awaiting y/n`, lw - 16))])
    for (const q of s.questions ?? []) lines.push([plain("[ASK:PENDING] ", C.secondary), plain(clip(`${q.capability} capture silent`, lw - 15))])
    for (const p of s.proposals ?? []) lines.push([plain("[WORKFLOW:PENDING] ", C.secondary), plain(clip(p.proposal_id, lw - 20))])
    for (const i of s.investigations.slice(-4)) lines.push([plain("[INVEST] ", C.info), plain(clip(`${i.playbook} → ${i.status}`, lw - 10))])
    for (const e of this.recent.slice(-6)) lines.push([dim(`${e.at.slice(11, 19)} `), plain(`[${e.tag}] `, C.info), plain(clip(e.text, lw - 24))])
    this.log.content = styled(lines.length ? lines : [[dim("  nothing logged yet")]])
  }

  private drawGates(s: Snapshot) {
    const w = this.inner(0.4)
    const lines: Line[] = []
    const q = this.question()
    if (q) {
      lines.push([bolded("▶ CAPTURE SILENT · operator needed", C.secondary)])
      lines.push([dim("  why: "), plain(clip(`${q.reason}: ${q.detail}`, w - 8))])
      for (const [key, choice] of QUESTION_KEYS) {
        if (!q.options.includes(choice)) continue
        lines.push([bolded(`  ${key}`, C.primary), plain(clip(` ${q.option_labels?.[choice] ?? choice}`, w - 4))])
      }
    }
    const pr = this.proposal()
    if (pr) {
      lines.push([bolded("▶ WORKFLOW PROPOSED BY THE MODEL", C.secondary)])
      lines.push([dim("  "), plain(clip(`${pr.proposal_id}: ${pr.name}`, w - 4))])
      lines.push([dim("  at most "), plain(`${pr.max_runs} runs`), dim(` · ${pr.agents} agent step${pr.agents === 1 ? "" : "s"}`)])
      lines.push([dim("  runs: "), plain(clip(pr.capabilities.join(", ") || "-", w - 9))])
      lines.push([bolded("  p", C.success), plain(" install   "), bolded("x", C.error), plain(" reject"), dim("   (file: redops workflow show)")])
    }
    if (!s.gates.length) {
      lines.push([dim("no gate pending")])
      if (s.runbook_gates?.length) lines.push([dim("gated phases: " + s.runbook_gates.join(", "))])
    }
    this.gateIndex = Math.min(this.gateIndex, Math.max(0, s.gates.length - 1))
    s.gates.forEach((g, i) => {
      lines.push([bolded(i === this.gateIndex ? "▶ GATE PENDING" : "  GATE PENDING", C.secondary)])
      lines.push([dim("  phase: "), plain(g.phase)])
      lines.push([dim("  reason: "), plain(clip(g.reason, w - 10))])
    })
    if (s.gates.length) lines.push([bolded("y", C.success), plain(" Approve   "), bolded("n", C.error), plain(" Decline")])
    for (const a of s.approvals.slice(-2)) lines.push([dim(`${a.decision} ${a.phase} by ${a.actor}`)])
    lines.push([dim("Target "), plain(clip(s.target, w - 8))])
    lines.push([dim("STEER AGENT (ctrl+s)")])
    this.gates.content = styled(lines)
  }

  runLive(): boolean {
    return !!this.snap?.live && this.snap.status === "running"
  }

  async decide(approve: boolean) {
    const g = this.snap?.gates[this.gateIndex]
    if (!g) return this.ctx.notify("No gate pending", "warn")
    try {
      await this.ctx.bridge.call("decide", { engagement_id: this.ctx.engagementId, phase: g.phase, approve })
      this.ctx.notify(`${approve ? "Approved" : "Declined"}: ${g.phase}`)
    } catch (e) {
      this.ctx.notify((e as Error).message, "error")
    }
    await this.refresh()
  }

  question() {
    return this.snap?.questions?.[0]
  }

  proposal() {
    return this.snap?.proposals?.[0]
  }

  async decideProposal(approve: boolean) {
    const p = this.proposal()
    if (!p) return this.ctx.notify("No workflow proposal pending", "warn")
    try {
      await this.ctx.bridge.call("proposal_decide", {
        engagement_id: this.ctx.engagementId,
        proposal_id: p.proposal_id,
        approve,
        sha256: p.sha256,
      })
      this.ctx.notify(approve ? `Installed workflow ${p.proposal_id}: the model can call it from its next action` : `Rejected workflow ${p.proposal_id}`)
    } catch (e) {
      this.ctx.notify((e as Error).message, "error")
    }
    await this.refresh()
  }

  async answer(choice: string, value = "") {
    const q = this.question()
    if (!q) return this.ctx.notify("No question pending", "warn")
    try {
      await this.ctx.bridge.call("answer", { engagement_id: this.ctx.engagementId, question_id: q.question_id, choice, value })
      this.ctx.notify(`Answered: ${choice}${value ? ` (${value})` : ""}`)
    } catch (e) {
      this.ctx.notify((e as Error).message, "error")
    }
    await this.refresh()
  }

  private startBudgetEntry() {
    if (!this.limits || !this.snap || this.snap.status !== "running") {
      this.ctx.notify("The context size can be changed while an engagement is running", "warn")
      return
    }
    this.budgetEntry = true
    this.steer.value = String(this.snap.context_budget ?? this.limits.default)
    this.steer.placeholder = `context size, ${fmtTokens(this.limits.floor)} to ${fmtTokens(this.limits.ceiling)} tokens (up/down slides, enter applies, esc back)`
    this.focusSteer(true)
  }

  private async sendBudget() {
    let n: number | null
    try {
      n = parseBudget(this.steer.value)
      if (n === null) throw new Error("type a number of tokens (automatic can only be chosen before a run starts)")
    } catch (e) {
      this.ctx.notify((e as Error).message, "error")
      return
    }
    try {
      const r = await this.ctx.bridge.call<{ tokens: number; clamped: boolean }>("set_context_budget", {
        engagement_id: this.ctx.engagementId, tokens: this.limits ? clampBudget(n, this.limits) : n,
      })
      this.focusSteer(false)
      this.ctx.notify(`Context size ${fmtTokens(r.tokens)} tokens${r.clamped ? " (limited by the model's window)" : ""}, applied from the next step`)
    } catch (e) {
      this.ctx.notify((e as Error).message, "error")
    }
    await this.refresh()
  }

  private startHarEntry() {
    this.harEntry = true
    this.steer.value = ""
    this.steer.placeholder = "HAR path inside the capture directory (enter imports, esc back)"
    this.focusSteer(true)
  }

  private async sendHar() {
    const path = this.steer.value.trim()
    if (!path) return
    this.steer.value = ""
    this.focusSteer(false)
    await this.answer("import_har", path)
  }

  async cancel() {
    try {
      await this.ctx.bridge.call("cancel", { engagement_id: this.ctx.engagementId })
      this.ctx.notify("Cancel requested: running tools are being stopped", "warn")
    } catch (e) {
      this.ctx.notify((e as Error).message, "warn")
    }
    await this.refresh()
  }

  async sendSteer() {
    const text = this.steer.value.trim()
    if (!text) return
    try {
      await this.ctx.bridge.call("steer", { engagement_id: this.ctx.engagementId, instruction: text })
      this.steer.value = ""
      this.ctx.notify("Steering directive sent")
      this.focusSteer(false)
    } catch (e) {
      this.ctx.notify((e as Error).message, "error")
    }
  }

  focusSteer(on: boolean) {
    this.steering = on
    if (on) this.steer.focus()
    else {
      this.steer.blur()
      this.harEntry = false
      this.budgetEntry = false
      this.steer.placeholder = "next step override (ctrl+s)"
    }
  }

  capturing() {
    return this.steering
  }

  onCapturedKey(k: KeyEvent): boolean {
    if (k.name === "escape") {
      this.focusSteer(false)
      return true
    }
    if (this.budgetEntry && this.limits && (k.name === "up" || k.name === "down")) {
      let current: number | null = null
      try {
        current = parseBudget(this.steer.value)
      } catch {}
      this.steer.value = String(stepBudget(current ?? this.snap?.context_budget ?? null, k.name === "up" ? 1 : -1, this.limits))
      return true
    }
    return false
  }

  onKey(k: KeyEvent): boolean {
    if (!k.ctrl && this.question()) {
      const choice = QUESTION_KEYS.find(([key]) => key === k.name)?.[1]
      if (choice && this.question()!.options.includes(choice)) {
        if (choice === "import_har") this.startHarEntry()
        else void this.answer(choice)
        return true
      }
    }
    if (!k.ctrl && this.proposal() && (k.name === "p" || k.name === "x")) {
      void this.decideProposal(k.name === "p")
      return true
    }
    switch (k.name) {
      case "y":
        void this.decide(true)
        return true
      case "n":
        void this.decide(false)
        return true
      case "c":
        void this.cancel()
        return true
      case "b":
        this.startBudgetEntry()
        return true
      case "r":
        void this.refresh()
        return true
      case "up":
        this.gateIndex = Math.max(0, this.gateIndex - 1)
        this.draw()
        return true
      case "down":
        this.gateIndex = Math.min((this.snap?.gates.length ?? 1) - 1, this.gateIndex + 1)
        this.draw()
        return true
    }
    if (k.ctrl && k.name === "s") {
      this.focusSteer(true)
      return true
    }
    return false
  }

  keys(): Array<[string, string]> {
    if (this.steering)
      return this.budgetEntry
        ? [["↑↓", "slide"], ["enter", "apply"], ["esc", "back"]]
        : [["enter", this.harEntry ? "import HAR" : "send"], ["esc", "back"]]
    if (this.question())
      return [["w", "wait"], ["i", "import HAR"], ["s", "skip"], ["a", "abort"], ["c", "cancel run"], ["ctrl+s", "steer"]]
    if (this.proposal())
      return [["p", "install workflow"], ["x", "reject workflow"], ["y", "approve gate"], ["n", "decline gate"], ["c", "cancel run"], ["ctrl+s", "steer"]]
    return [["y", "approve gate"], ["n", "decline gate"], ["c", "cancel run"], ["b", "context size"], ["ctrl+s", "steer"], ["r", "refresh"]]
  }
}
