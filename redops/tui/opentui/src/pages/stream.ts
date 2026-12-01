import { BoxRenderable, InputRenderable, ScrollBoxRenderable, TextRenderable } from "@opentui/core"
import type { KeyEvent } from "@opentui/core"
import { Page } from "../page"
import { C } from "../theme"
import { banners, bolded, clip, dim, eventLine, plain, styled, type Snapshot, type StreamEvent } from "../view"

const SHOWN = 400

export class StreamPage extends Page {
  readonly id = "stream" as const
  readonly title = "Stream"
  events: StreamEvent[] = []
  paused = false
  private seq = 0
  private engagement = ""
  private head: TextRenderable
  private side: TextRenderable
  private phases: TextRenderable
  private feed: TextRenderable
  private feedBox: ScrollBoxRenderable
  private steer: InputRenderable
  private steering = false
  private snap: Snapshot | null = null
  private scopeText = ""

  constructor(ctx: ConstructorParameters<typeof Page>[0]) {
    super(ctx)
    this.head = this.text([], { height: 1, paddingX: 1 })
    const row = new BoxRenderable(ctx.renderer, { flexDirection: "row", flexGrow: 1, width: "100%" })
    const left = new BoxRenderable(ctx.renderer, { flexDirection: "column", width: 34 })
    const scopeBox = this.panel("SCOPE · ENFORCED", { flexGrow: 1, paddingX: 1 })
    this.side = this.text()
    scopeBox.add(this.side)
    const queueBox = this.panel("PHASE QUEUE", { flexGrow: 1, paddingX: 1 })
    this.phases = this.text()
    queueBox.add(this.phases)
    left.add(scopeBox)
    left.add(queueBox)
    const right = this.panel("LIVE EXECUTION & AUDIT STREAM", { flexGrow: 1 })
    this.feedBox = new ScrollBoxRenderable(ctx.renderer, { flexGrow: 1, stickyScroll: true, stickyStart: "bottom", width: "100%" })
    this.feed = this.text()
    this.feedBox.add(this.feed)
    this.steer = new InputRenderable(ctx.renderer, {
      placeholder: "STEER > next step override (ctrl+s)",
      width: "100%",
      backgroundColor: C.bgLowest,
      focusedBackgroundColor: C.selected,
    })
    this.steer.on("enter", () => void this.sendSteer())
    right.add(this.feedBox)
    right.add(this.steer)
    row.add(left)
    row.add(right)
    this.root.add(this.head)
    this.root.add(row)
  }

  async refresh() {
    const id = this.ctx.engagementId
    if (!id) {
      this.head.content = styled([[bolded("Live Run & Log Stream"), dim("  no engagement selected")]])
      return
    }
    if (id !== this.engagement) {
      this.engagement = id
      this.events = []
      this.seq = 0
      this.scopeText = ""
    }
    try {
      this.snap = await this.ctx.bridge.call<Snapshot>("snapshot", { engagement_id: id })
      if (!this.paused) {
        const r = await this.ctx.bridge.call<{ live: boolean; seq: number; events: StreamEvent[] }>("stream", {
          engagement_id: id,
          after: this.snap.live ? this.seq : 0,
        })
        if (r.live) {
          this.events = this.events.concat(r.events).slice(-SHOWN)
          this.seq = r.seq
        } else {
          this.events = r.events.slice(-SHOWN) // past run: the ledger lines, replacing not appending
        }
      }
      if (!this.scopeText && this.snap.scope_path) {
        try {
          const sc = await this.ctx.bridge.call<any>("scope_preview", { path: this.snap.scope_path })
          this.scopeText = sc.text
        } catch (e) {
          this.scopeText = `(${(e as Error).message})`
        }
      }
    } catch (e) {
      this.ctx.notify(`Stream failed: ${(e as Error).message}`, "error")
    }
    this.draw()
  }

  private draw() {
    const s = this.snap
    if (!s) return
    const b = banners(s)
    this.head.content = styled([
      [
        bolded("Live Run & Log Stream"),
        dim(` › ${s.engagement_id} · ${s.runbook}`),
        dim(`  stream: ${this.paused ? "PAUSED" : "following"} · ${s.events} events · ${s.scope_denials} scope violations`),
        ...(b.length ? [plain("  " + b[0].text.split(":")[0], b[0].color)] : []),
      ],
    ])
    this.side.content = styled(
      (this.scopeText || (s.scope_path ? "" : "(scope file not known for a past run)")).split("\n").map((l) => [plain(clip(l, 30), C.muted)]),
    )
    this.phases.content = styled(
      s.phases.map((p) => {
        const color = p.state === "DONE" ? (p.incomplete ? C.tertiary : C.success) : p.state === "RUNNING" ? C.info : p.state === "GATE" ? C.secondary : C.muted
        return [plain(p.state === "RUNNING" || p.state === "GATE" ? "▶ " : "  ", C.primary), plain(clip(p.phase, 18).padEnd(19)), plain(p.state === "DONE" && p.incomplete ? "PARTIAL" : p.state, color)]
      }),
    )
    const width = Math.max(30, this.ctx.renderer.width - 40)
    this.feed.content = styled(this.events.map((e) => eventLine(e, width)))
  }

  togglePause() {
    this.paused = !this.paused
    this.draw()
    if (!this.paused) void this.refresh()
  }

  async sendSteer() {
    const text = this.steer.value.trim()
    if (!text) return
    try {
      await this.ctx.bridge.call("steer", { engagement_id: this.ctx.engagementId, instruction: text })
      this.steer.value = ""
      this.ctx.notify("Steering directive sent")
      this.focusSteer(false)
      await this.refresh()
    } catch (e) {
      this.ctx.notify((e as Error).message, "error")
    }
  }

  focusSteer(on: boolean) {
    this.steering = on
    if (on) this.steer.focus()
    else this.steer.blur()
  }

  capturing() {
    return this.steering
  }

  onCapturedKey(k: KeyEvent): boolean {
    if (k.name === "escape") {
      this.focusSteer(false)
      return true
    }
    return false
  }

  onKey(k: KeyEvent): boolean {
    if (k.ctrl && k.name === "s") {
      this.focusSteer(true)
      return true
    }
    switch (k.name) {
      case "p":
        this.togglePause()
        return true
      case "y":
      case "n": {
        const g = this.snap?.gates[0]
        if (!g) {
          this.ctx.notify("No gate pending", "warn")
          return true
        }
        void this.ctx.bridge
          .call("decide", { engagement_id: this.ctx.engagementId, phase: g.phase, approve: k.name === "y" })
          .then(() => this.ctx.notify(`${k.name === "y" ? "Approved" : "Declined"}: ${g.phase}`))
          .catch((e) => this.ctx.notify((e as Error).message, "error"))
          .finally(() => void this.refresh())
        return true
      }
      case "r":
        void this.refresh()
        return true
      case "up":
        this.feedBox.scrollBy(-1)
        return true
      case "down":
        this.feedBox.scrollBy(1)
        return true
    }
    return false
  }

  keys(): Array<[string, string]> {
    return this.steering
      ? [["enter", "send"], ["esc", "back"]]
      : [["↑↓", "scroll"], ["p", this.paused ? "resume" : "pause"], ["y", "approve gate"], ["n", "decline gate"], ["ctrl+s", "steer"], ["r", "refresh"]]
  }
}
