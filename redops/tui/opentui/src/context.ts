// The context budget control: how many tokens of findings the model is shown each step.
// Used by the new-engagement form and the cockpit (a slider drawn in text plus a textbox).

export interface ContextLimits {
  model: string
  window: number
  window_source: string
  floor: number
  ceiling: number
  default: number
  limited_by?: string
}

/** "24000", "24,000" or "24k" to tokens; empty is automatic (null); anything else is an error. */
export function parseBudget(text: string): number | null {
  const t = text.trim().toLowerCase().replace(/,/g, "")
  if (!t || t === "auto") return null
  const m = /^(\d+(?:\.\d+)?)(k?)$/.exec(t)
  if (!m) throw new Error(`"${text.trim()}" is not a number of tokens (use 24000, 24k or leave empty for automatic)`)
  const n = Math.round(Number(m[1]) * (m[2] ? 1000 : 1))
  if (n <= 0) throw new Error("the context budget must be above zero")
  return n
}

export function clampBudget(n: number, l: ContextLimits): number {
  return Math.max(l.floor, Math.min(l.ceiling, Math.round(n)))
}

/** One step of the slider: about 5% of the range, rounded to 100 tokens, never less than 100. */
export function stepBudget(current: number | null, dir: 1 | -1, l: ContextLimits): number {
  const step = Math.max(100, Math.round(((l.ceiling - l.floor) * 0.05) / 100) * 100)
  const from = current ?? l.default
  return clampBudget(from + dir * step, l)
}

export function fmtTokens(n: number): string {
  return n >= 10000 ? `${Math.round(n / 1000)}k` : n.toLocaleString("en-US")
}

/** `[███████░░░░░░░]` with the knob position proportional to the value inside [floor, ceiling]. */
export function sliderBar(value: number, l: ContextLimits, width = 28): string {
  const span = Math.max(1, l.ceiling - l.floor)
  const filled = Math.round((Math.max(0, Math.min(span, value - l.floor)) / span) * width)
  return "█".repeat(filled) + "░".repeat(width - filled)
}

/** The line shown under the textbox, for the typed text (empty = automatic). */
export function budgetSummary(text: string, l: ContextLimits | null): string {
  if (!l) return "context size: waiting for the model's limits"
  let n: number | null
  try {
    n = parseBudget(text)
  } catch (e) {
    return (e as Error).message
  }
  const value = n === null ? l.default : clampBudget(n, l)
  const share = Math.round((value / l.window) * 100)
  const note = n === null ? "automatic" : n !== value ? `clamped from ${fmtTokens(n)}` : "set by you"
  const fixed = l.ceiling <= l.floor ? ` · range fixed by ${l.limited_by ?? "the model"}'s ${fmtTokens(l.window)} window` : ""
  return `${sliderBar(value, l)} ${fmtTokens(value)} of ${fmtTokens(l.ceiling)} max · ${share}% of the ${fmtTokens(l.window)} window · ${note}${fixed}`
}
