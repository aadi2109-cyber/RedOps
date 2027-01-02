import { BoxRenderable, TextRenderable } from "@opentui/core"
import type { CliRenderer, KeyEvent } from "@opentui/core"
import type { Bridge } from "./protocol"
import { C } from "./theme"
import { styled, type Line } from "./view"

export interface Ctx {
  renderer: CliRenderer
  bridge: Bridge
  /** The engagement the Cockpit/Stream/Audit pages show. */
  engagementId: string
  navigate(id: PageId): void
  notify(text: string, level?: "info" | "warn" | "error"): void
  /** Build the plan for the form values and show the confirmation modal. */
  openPlan(values: {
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
    no_llm?: boolean
  }): Promise<void>
  select(engagementId: string): void
}

export type PageId = "cockpit" | "stream" | "scope" | "audit" | "findings"

export abstract class Page {
  abstract readonly id: PageId
  abstract readonly title: string
  readonly root: BoxRenderable

  constructor(protected ctx: Ctx) {
    this.root = new BoxRenderable(ctx.renderer, {
      flexDirection: "column",
      flexGrow: 1,
      width: "100%",
      backgroundColor: C.bg,
      visible: false,
    })
  }

  show(on: boolean) {
    this.root.visible = on
    if (on) void this.refresh()
  }
  abstract refresh(): Promise<void>
  /** Handle a key when no input has focus. Return true if handled. */
  abstract onKey(k: KeyEvent): boolean
  /** An input has focus: global keys must not fire. */
  capturing(): boolean {
    return false
  }
  /** Key while capturing (the focused input already received it). Return true if handled. */
  onCapturedKey(_k: KeyEvent): boolean {
    return false
  }
  /** Footer hints, as [key, label]. */
  abstract keys(): Array<[string, string]>
  /** Called when the bridge pushes an event (gate raised, run finished...). */
  onPush(_name: string, _data: any) {
    void this.refresh()
  }

  protected panel(title: string, opts: Record<string, unknown> = {}): BoxRenderable {
    return new BoxRenderable(this.ctx.renderer, {
      border: true,
      borderStyle: "single",
      borderColor: C.border,
      title: ` ${title} `,
      titleColor: C.muted,
      backgroundColor: C.panel,
      flexDirection: "column",
      ...opts,
    })
  }

  protected text(lines: Line[] = [], opts: Record<string, unknown> = {}): TextRenderable {
    return new TextRenderable(this.ctx.renderer, { content: styled(lines), wrapMode: "none", ...opts })
  }

  /** Width available inside a panel that spans `fraction` of the screen. */
  protected inner(fraction = 1): number {
    return Math.max(20, Math.floor(this.ctx.renderer.width * fraction) - 4)
  }
}
