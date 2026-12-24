import { expect, test } from "bun:test"
import { banners, wrapText, clip, confidenceLabel, findingDetail, ledgerBadge, phaseLabel, tableLines } from "../src/view"
import { C } from "../src/theme"
import { auditOk, findingRow, phase, snapshot } from "./fake"

test("a phase with problems is never plain DONE", () => {
  expect(phaseLabel(phase("scanning", "DONE") as any).text).toBe("DONE")
  const l = phaseLabel(phase("scanning", "DONE", { incomplete: true, problems: 2 }) as any)
  expect(l.text).toBe("PARTIAL (2 issues)")
  expect(l.color).toBe(C.tertiary)
})

test("banners: INCOMPLETE, failed, degraded audit and halted budget are loud; clean says complete", () => {
  const inc = banners(snapshot({ outcome: "INCOMPLETE", reasons: ["port_scan partial"] }))
  expect(inc.map((b) => b.text)).toContain("INCOMPLETE: port_scan partial")
  expect(inc.some((b) => b.text.startsWith("complete"))).toBe(false)

  const bad = banners(snapshot({
    outcome: "failed", reasons: ["boom"], audit: { state: "degraded", detail: "disk full" },
    budget: { halted: true, halt_reason: "hard limit" },
  }))
  const texts = bad.map((b) => b.text)
  expect(texts).toContain("AUDIT DEGRADED: disk full")
  expect(texts).toContain("LLM BUDGET HALTED: hard limit")
  expect(texts).toContain("RUN FAILED: boom")

  expect(banners(snapshot({ outcome: "complete" }))[0].text).toStartWith("complete")
  expect(banners(snapshot({ cancel_requested: "operator (tui)" })).map((b) => b.text)).toContain(
    "CANCEL REQUESTED: operator (tui)")
})

test("ledger badge is verified only when the chain verifies and the writer is healthy", () => {
  expect(ledgerBadge(auditOk as any).text).toBe("ledger: verified")
  expect(ledgerBadge({ ...auditOk, health: { state: "degraded" } } as any).text).toBe("ledger: DEGRADED")
  const failed = { ...auditOk, verification: { ...auditOk.verification, ok: false, errors: [{ seq: 3 }] } }
  expect(ledgerBadge(failed as any).text).toContain("FAILED verification")
  expect(ledgerBadge(null).text).toBe("ledger: unknown")
})

test("tables clip cells and mark the selected row", () => {
  const lines = tableLines(
    [{ label: "a", width: 5, cell: (r: string) => ({ text: r }) }, { label: "b", width: "flex", cell: (r: string) => ({ text: r }) }],
    ["abcdefghij"], 30, 0)
  const text = lines.map((l) => l.map((c) => c.text).join(""))
  expect(text[1].startsWith("▶ ")).toBe(true)
  expect(text[1]).toContain("abcd…")
  expect(clip("x".repeat(50), 10).length).toBe(10)
})

test("a long failure reason is wrapped over several banner lines, none cut off", () => {
  const reason = "objective failed: obj-2: No tool ran: unknown tool 'x'; allowed: " + "port_scan, ".repeat(30)
  const lines = banners(snapshot({ outcome: "INCOMPLETE", reasons: [reason, "second reason"] })).map((b) => b.text)
  expect(lines.length).toBeGreaterThan(3)
  expect(lines.every((l) => l.length <= 110)).toBe(true)
  expect(lines.join(" ")).toContain("second reason")
  expect(wrapText("short")).toEqual(["short"])
})

const text = (lines: any[][]) => lines.map((l) => l.map((c: any) => c.text).join("")).join("\n")

test("an unconfirmed passive candidate never looks like a confirmed finding", () => {
  expect(confidenceLabel(findingRow() as any).text).toBe("reported")
  const cand = confidenceLabel(findingRow({ confirmed: false }) as any)
  expect(cand.text).toBe("UNCONFIRMED")
  expect(cand.color).toBe(C.tertiary)
  expect(confidenceLabel(findingRow({ group: "surface" }) as any).text).toBe("fact")
})

test("finding detail shows where, who found it, how to look again and the evidence", () => {
  const out = text(findingDetail(findingRow() as any, 100))
  expect(out).toContain("Reflected XSS in q")
  expect(out).toContain("10.0.0.5:8080/search")
  expect(out).toContain("owasp_checker builtin-1.0 (web_vuln_scan)")
  expect(out).toContain("re-run web_vuln_scan on 10.0.0.5")
  expect(out).toContain('"param": "q"')
  expect(out).not.toContain("verify it before reporting")
})

test("finding detail warns on an unconfirmed candidate and says when evidence was cut", () => {
  const out = text(findingDetail(findingRow({ confirmed: false, evidence_truncated: true }) as any, 100))
  expect(out).toContain("verify it before reporting it")
  expect(out).toContain("full evidence is in findings.json")
})
