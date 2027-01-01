import { BoxRenderable, TextRenderable, createCliRenderer } from "@opentui/core"
import type { CliRenderer, KeyEvent } from "@opentui/core"
import { AuditPage } from "./pages/audit"
import { CockpitPage } from "./pages/cockpit"
import { FindingsPage } from "./pages/findings"
import { ScopePage } from "./pages/scope"
import { StreamPage } from "./pages/stream"
import { Page, type Ctx, type PageId } from "./page"
import { PlanModal, type PlanInfo } from "./plan"
import type { Bridge } from "./protocol"
import { C } from "./theme"
import { bolded, dim, ledgerBadge, plain, styled, type AuditInfo } from "./view"

const ORDER: PageId[] = ["cockpit", "stream", "scope", "audit", "findings"]

export class App implements Ctx {
  engagementId = ""
  pages: { cockpit: CockpitPage; stream: StreamPage; scope: ScopePage; audit: AuditPage; findings: FindingsPage }
  current: PageId = "scope"
  modal: PlanModal | null = null
  private nav: TextRenderable
  private footer: TextRenderable
  private status: TextRenderable
  private body: BoxRenderable
  private message = { text: "", level: "info" as "info" | "warn" | "error", until: 0 }
  private ledger: AuditInfo | null = null
  private timer: ReturnType<typeof setInterval> | null = null
  private bridgeDown = ""
  onQuit: () => void = () => {}

  constructor(public renderer: CliRenderer, public bridge: Bridge) {
    const root = new BoxRenderable(renderer, { flexDirection: "column", width: "100%", height: "100%", backgroundColor: C.bg })
    this.nav = new TextRenderable(renderer, { content: "", height: 1, paddingX: 1 })
    this.body = new BoxRenderable(renderer, { flexDirection: "column", flexGrow: 1, width: "100%" })
    this.status = new TextRenderable(renderer, { content: "", height: 1, paddingX: 1 })
    this.footer = new TextRenderable(renderer, { content: "", height: 1, paddingX: 1 })
    this.pages = {
      cockpit: new CockpitPage(this),
      stream: new StreamPage(this),
      scope: new ScopePage(this),
      audit: new AuditPage(this),
      findings: new FindingsPage(this),
    }
    for (const id of ORDER) this.body.add(this.pages[id].root)
    root.add(this.nav)
    root.add(this.body)
    root.add(this.status)
    root.add(this.footer)
    renderer.root.add(root)

    renderer.keyInput.on("keypress", (k) => this.onKey(k))
    bridge.onPush((name, data) => this.onPush(name, data))
    bridge.onExit((reason) => {
      this.bridgeDown = reason
      this.notify(`Python bridge stopped: ${reason.split("\n")[0]}`, "error")
      this.draw()
    })
  }

  async start() {
    this.navigate("scope")
    this.timer = setInterval(() => void this.tick(), 1000)
    await this.tick()
  }

  private async tick() {
    if (this.bridgeDown) return
    await this.page().refresh()
    try {
      this.ledger = await this.bridge.call<AuditInfo>("audit", { engagement_id: this.engagementId })
    } catch {}
    this.draw()
  }

  page(): Page {
    return this.pages[this.current]
  }

  navigate(id: PageId) {
    const prev = this.page()
    if (prev.capturing()) prev.onCapturedKey({ name: "escape" } as KeyEvent)
    this.current = id
    for (const p of ORDER) this.pages[p].show(p === id)
    this.draw()
  }

  select(engagementId: string) {
    this.engagementId = engagementId
  }

  notify(text: string, level: "info" | "warn" | "error" = "info") {
    this.message = { text, level, until: Date.now() + 6000 }
    this.draw()
  }

  async openPlan(values: {
    target: string
    scope: string
    runbook: string
    goal: string
    context_budget?: number | null
    workflow?: string
    workflow_options?: string[]
    knowledge?: string[]
    tool_pins?: string[]
    cookie?: string
  }) {
    try {
      const res = await this.bridge.call<PlanInfo>("plan", values)
      this.modal?.destroy()
      this.modal = new PlanModal(this.renderer, res, {
        confirm: (confirmed) => void this.startRun(res.digest, confirmed),
        cancel: () => {
          this.closeModal()
          this.notify("Not started; nothing was run")
        },
      })
      this.renderer.root.add(this.modal.root)
      this.draw()
    } catch (e) {
      this.notify(`Cannot build the plan: ${(e as Error).message}`, "error")
    }
  }

  private closeModal() {
    this.modal?.destroy()
    this.modal = null
    this.draw()
  }

  private async startRun(digest: string, confirmed: boolean) {
    try {
      const r = await this.bridge.call<{ engagement_id: string }>("start", { digest, confirmed })
      this.closeModal()
      this.select(r.engagement_id)
      this.navigate("cockpit")
      this.notify(`Started ${r.engagement_id}`)
    } catch (e) {
      this.closeModal()
      this.notify(`Not started: ${(e as Error).message}`, "error")
    }
  }

  private onPush(name: string, data: any) {
    if (name === "run_finished") {
      const incomplete = data.outcome !== "complete"
      this.notify(
        `${data.engagement_id}: ${data.status}${incomplete ? ` (${data.outcome}: ${(data.reasons ?? []).join("; ")})` : ""}` +
          (data.report_md || data.report ? ` · report ${data.report_md || data.report} (5 Findings)` : ""),
        incomplete ? "warn" : "info",
      )
    } else if (name === "gate") {
      this.notify(`Approval needed: ${data.phase} (y approve / n decline on Cockpit)`, "warn")
    } else if (name === "proposal") {
      this.notify(`The model proposed workflow ${data.proposal_id}: p install / x reject on Cockpit`, "warn")
    } else if (name === "question") {
      this.notify(`Capture silent (${data.reason}): w wait / i import HAR / s skip / a abort on Cockpit`, "warn")
    }
    void this.page().onPush(name, data)
  }

  onKey(k: KeyEvent) {
    if (k.ctrl && k.name === "c") return this.quit()
    if (this.modal) {
      this.modal.onKey(k)
      return
    }
    const page = this.page()
    if (page.capturing()) {
      page.onCapturedKey(k)
      return
    }
    if (k.name === "q" && !k.ctrl) return this.quit()
    if (/^[1-5]$/.test(k.name) && !k.ctrl) {
      this.navigate(ORDER[Number(k.name) - 1])
      return
    }
    if (page.onKey(k)) k.preventDefault() // a handled key must not also reach an input it just focused
    this.draw()
  }

  quit() {
    if (this.timer) clearInterval(this.timer)
    this.bridge.close()
    this.onQuit()
  }

  draw() {
    const chunks: any[] = [bolded("REDOPS", C.primary), plain("  ")]
    ORDER.forEach((id, i) => {
      const label = `${i + 1} ${this.pages[id].title}`
      chunks.push(id === this.current ? bolded(`[${label}]`, C.primary) : dim(` ${label} `))
      chunks.push(plain(" "))
    })
    if (this.engagementId) chunks.push(dim(`  ${this.engagementId}`))
    this.nav.content = styled([chunks])

    const m = this.message
    const color = m.level === "error" ? C.error : m.level === "warn" ? C.tertiary : C.info
    this.status.content = styled([
      this.bridgeDown
        ? [bolded("BRIDGE DOWN: " + this.bridgeDown.split("\n")[0], C.error)]
        : Date.now() < m.until
          ? [plain(m.text, color)]
          : [dim("")],
    ])
    const badge = ledgerBadge(this.ledger)
    const hints = this.modal ? this.modal.keys() : this.page().keys()
    const line: any[] = []
    for (const [k, label] of hints) line.push(bolded(k, C.primary), dim(" " + label + "   "))
    line.push(dim("1–5 pages   q quit   "), plain("RedOps · ", C.muted), plain(badge.text, badge.color))
    this.footer.content = styled([line])
  }
}

export async function run(bridge: Bridge) {
  const renderer = await createCliRenderer({ exitOnCtrlC: false })
  const app = new App(renderer, bridge)
  app.onQuit = () => {
    renderer.destroy()
    setTimeout(() => process.exit(0), 50)
  }
  await app.start()
  return app
}
