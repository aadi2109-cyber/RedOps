import { BoxRenderable, TextRenderable } from "@opentui/core"
import type { CliRenderer, KeyEvent } from "@opentui/core"
import { C } from "./theme"
import { bolded, dim, plain, styled, type Line } from "./view"

export interface PlanInfo {
  text: string
  digest: string
  requires_confirmation: boolean
  target_in_scope: boolean
  plan: { target_rejection?: string; warnings?: string[] }
}

/**
 * The preflight plan the operator must confirm before anything runs. Confirm is refused
 * when the target is out of scope; an active plan needs an explicit `y`.
 */
export class PlanModal {
  readonly root: BoxRenderable

  constructor(
    renderer: CliRenderer,
    private info: PlanInfo,
    private handlers: { confirm: (confirmed: boolean) => void; cancel: () => void },
  ) {
    this.root = new BoxRenderable(renderer, {
      position: "absolute",
      top: 1,
      left: 2,
      right: 2,
      bottom: 3,
      zIndex: 100,
      border: true,
      borderStyle: "double",
      borderColor: info.target_in_scope ? C.secondary : C.error,
      backgroundColor: C.panelHigh,
      title: " Engagement plan - nothing has been sent yet ",
      titleColor: C.text,
      flexDirection: "column",
      paddingX: 1,
    })
    const body = new TextRenderable(renderer, { content: info.text, fg: C.text, wrapMode: "none", flexGrow: 1 })
    const lines: Line[] = []
    if (!info.target_in_scope) {
      lines.push([bolded(`TARGET OUT OF SCOPE: ${info.plan.target_rejection ?? ""}. Cannot start.`, C.error)])
      lines.push([bolded("esc", C.primary), dim(" close")])
    } else {
      lines.push([
        bolded("y", C.success),
        plain(info.requires_confirmation ? " Confirm and start   " : " Start   "),
        bolded("esc", C.primary),
        plain(" Cancel"),
        dim(`   plan ${info.digest.slice(0, 12)}`),
      ])
    }
    const bar = new TextRenderable(renderer, { content: styled(lines), height: 1 })
    this.root.add(body)
    this.root.add(bar)
  }

  keys(): Array<[string, string]> {
    return this.info.target_in_scope ? [["y", "confirm and start"], ["esc", "cancel"]] : [["esc", "close"]]
  }

  onKey(k: KeyEvent) {
    if (k.name === "escape" || k.name === "n") return this.handlers.cancel()
    if (k.name === "y" && this.info.target_in_scope) this.handlers.confirm(true)
  }

  destroy() {
    this.root.destroyRecursively()
  }
}
