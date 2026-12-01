// Palette from the "RedOps Operator Cockpit" design (dark, flat, 2px corners -> single borders).
export const C = {
  primary: "#5BA4E6",
  secondary: "#F58220",
  tertiary: "#FACC15",
  error: "#F04848",
  errorContainer: "#4D1012",
  success: "#34D399",
  info: "#22D3EE",
  bg: "#0B0C0E",
  bgLowest: "#07080A",
  panel: "#111216",
  panelHigh: "#17191E",
  selected: "#22252C",
  text: "#E4E5E9",
  muted: "#8E939E",
  outline: "#525763",
  border: "#2A2D36",
} as const

export type Level = "ok" | "info" | "warn" | "error" | "gate" | "operator"

export const LEVEL_COLOR: Record<Level, string> = {
  ok: C.success,
  info: C.info,
  warn: C.tertiary,
  error: C.error,
  gate: C.secondary,
  operator: C.primary,
}
