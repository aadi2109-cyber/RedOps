// Runs the real Python bridge as a subprocess. Skipped unless REDOPS_PYTHON points at a
// Python with redops installed (CI sets it; locally: REDOPS_PYTHON=$(which python3) bun test).
import { expect, test } from "bun:test"
import { mkdtempSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { ProcessBridge, type Bridge } from "../src/protocol"

const py = process.env.REDOPS_PYTHON
const t = py ? test : test.skip

t("ProcessBridge talks to redops.tui.bridge: plan, refused start, audit, clean shutdown", async () => {
  const dir = mkdtempSync(join(tmpdir(), "redops-tui-"))
  writeFileSync(join(dir, "scope.yaml"), "domains:\n  - app.test\n")
  process.env.REDOPS_DATABASE_PATH = join(dir, "e.sqlite3")
  process.env.REDOPS_OPERATOR_LOG_PATH = join(dir, "op.jsonl")
  const bridge: Bridge = new ProcessBridge(py, dir)
  try {
    const hello = await bridge.call("hello")
    expect(hello.protocol).toBe(1)
    const rows = await bridge.call<any[]>("engagements")
    expect(rows.length).toBe(0)

    const plan = await bridge.call("plan", { target: "app.test", scope: join(dir, "scope.yaml") })
    expect(plan.requires_confirmation).toBe(true)
    expect(plan.target_in_scope).toBe(true)
    expect(plan.text).toContain("ENGAGEMENT PLAN")

    // an active plan is refused without explicit confirmation, and an unknown digest is refused
    await expect(bridge.call("start", { digest: plan.digest, confirmed: false })).rejects.toThrow(/confirmation/)
    await expect(bridge.call("start", { digest: "deadbeef", confirmed: true })).rejects.toThrow(/unknown plan/)

    const out = await bridge.call("plan", { target: "evil.test", scope: join(dir, "scope.yaml") })
    expect(out.target_in_scope).toBe(false)
    await expect(bridge.call("start", { digest: out.digest, confirmed: true })).rejects.toThrow(/out of scope/)

    const audit = await bridge.call("audit")
    expect(audit.verification.ok).toBe(true)
  } finally {
    bridge.close()
  }
})
