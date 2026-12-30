import { expect, test } from "bun:test"
import { budgetSummary, clampBudget, parseBudget, sliderBar, stepBudget, type ContextLimits } from "../src/context"

const limits: ContextLimits = { model: "m", window: 200_000, window_source: "table", floor: 2000, ceiling: 100_000, default: 32_000 }

test("parseBudget reads plain numbers, k and commas; empty or auto is automatic; the rest is an error", () => {
  expect(parseBudget("24000")).toBe(24000)
  expect(parseBudget(" 24k ")).toBe(24000)
  expect(parseBudget("1,500")).toBe(1500)
  expect(parseBudget("1.5k")).toBe(1500)
  expect(parseBudget("")).toBeNull()
  expect(parseBudget("AUTO")).toBeNull()
  expect(() => parseBudget("lots")).toThrow("not a number of tokens")
  expect(() => parseBudget("0")).toThrow("above zero")
})

test("stepBudget moves about 5% of the range and stays inside the limits", () => {
  expect(stepBudget(null, 1, limits)).toBe(32_000 + 4900)
  expect(stepBudget(99_000, 1, limits)).toBe(100_000)
  expect(stepBudget(2_500, -1, limits)).toBe(2_000)
  expect(clampBudget(1, limits)).toBe(2_000)
})

test("sliderBar is empty at the floor and full at the ceiling", () => {
  expect(sliderBar(2000, limits, 10)).toBe("░".repeat(10))
  expect(sliderBar(100_000, limits, 10)).toBe("█".repeat(10))
})

test("a window that leaves one possible value says who fixed it", () => {
  const fixed = { ...limits, window: 4096, floor: 987, ceiling: 987, default: 987, limited_by: "the local fallback model" }
  expect(budgetSummary("", fixed)).toContain("range fixed by the local fallback model's 4,096 window")
  expect(budgetSummary("", limits)).not.toContain("range fixed")
})
