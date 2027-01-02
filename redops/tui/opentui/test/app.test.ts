import { afterEach, expect, test } from "bun:test"
import { createTestRenderer } from "@opentui/core/testing"
import { App } from "../src/app"
import { auditOk, baseBridge, findingsInfo, planInfo, snapshot, type FakeBridge } from "./fake"

let cleanup: Array<() => Promise<void> | void> = []
afterEach(async () => {
  for (const c of cleanup.reverse()) await c()
  cleanup = []
})

async function boot(bridge: FakeBridge, width = 150, height = 45) {
  const t = await createTestRenderer({ width, height })
  const app = new App(t.renderer, bridge)
  app.onQuit = () => {}
  await app.start()
  cleanup.push(async () => {
    app.quit()
    await t.dispose()
  })
  const settle = async () => {
    await new Promise((r) => setTimeout(r, 30))
    await t.renderOnce()
  }
  const frame = async () => {
    await settle()
    return t.captureCharFrame()
  }
  const key = async (name: string, mods: { ctrl?: boolean } = {}) => {
    if (name === "return") t.mockInput.pressEnter()
    else if (name === "escape") t.mockInput.pressEscape()
    else if (name === "tab") t.mockInput.pressTab()
    else if (name === "down" || name === "up") t.mockInput.pressArrow(name)
    else t.mockInput.pressKey(name, mods)
    await settle()
  }
  const type = async (text: string) => {
    await t.mockInput.typeText(text)
    await settle()
  }
  return { app, t, frame, key, type, settle }
}

test("Scope page lists engagements and Enter opens one in the Cockpit", async () => {
  const b = baseBridge()
  const { app, frame, key } = await boot(b)
  let f = await frame()
  expect(f).toContain("Scope & Engagements")
  expect(f).toContain("eng-1")
  expect(f).toContain("eng-0")
  await key("return")
  f = await frame()
  expect(app.current).toBe("cockpit")
  expect(app.engagementId).toBe("eng-1")
  expect(f).toContain("Operator Cockpit")
  expect(f).toContain("JWT alg:none admin bypass")
  expect(b.called("snapshot").at(-1)!.params.engagement_id).toBe("eng-1")
})

test("new run: the plan is shown, Esc starts nothing, y confirms exactly that plan", async () => {
  const b = baseBridge()
  b.handlers.plan = () => planInfo()
  b.handlers.start = () => ({ engagement_id: "eng-new" })
  const { app, frame, key, type } = await boot(b)
  await key("n")
  await type("http://app.test")
  await key("tab")
  await type("scope.yaml")
  await key("return") // validates the scope and moves on to runbook
  expect(b.called("scope_preview").length).toBeGreaterThan(0)
  await key("return") // runbook -> goal
  await key("return") // goal -> no_llm
  await key("return") // no_llm -> workflow
  await key("return") // workflow -> options
  await key("return") // options -> knowledge
  await key("return") // knowledge -> adapters
  await key("return") // adapters -> cookie
  await key("return") // cookie -> context size
  await key("return") // context size -> plan
  expect(b.called("plan")[0].params).toEqual({
    target: "http://app.test", scope: "scope.yaml", runbook: "full-pentest", goal: "", context_budget: null,
  })
  let f = await frame()
  expect(f).toContain("nothing has been sent yet")
  expect(f).toContain("Explicit confirmation required")

  await key("escape")
  f = await frame()
  expect(f).toContain("Not started; nothing was run")
  expect(b.called("start")).toHaveLength(0)

  await app.openPlan({ target: "http://app.test", scope: "scope.yaml", runbook: "full-pentest", goal: "" })
  await key("y")
  expect(b.called("start")).toHaveLength(1)
  expect(b.called("start")[0].params).toEqual({ digest: "abcdef0123456789", confirmed: true })
  expect(app.engagementId).toBe("eng-new")
  expect(app.current).toBe("cockpit")
})

test("an out-of-scope plan cannot be confirmed", async () => {
  const b = baseBridge()
  b.handlers.plan = () => planInfo({ target_in_scope: false, plan: { target_rejection: "evil.test not allowed" } })
  b.handlers.start = () => ({ engagement_id: "x" })
  const { app, frame, key } = await boot(b)
  await app.openPlan({ target: "evil.test", scope: "s.yaml", runbook: "full-pentest", goal: "" })
  let f = await frame()
  expect(f).toContain("TARGET OUT OF SCOPE")
  await key("y")
  expect(b.called("start")).toHaveLength(0)
  await key("escape")
  expect(app.modal === null).toBe(true)
})

test("a refused start (bridge error) is shown and nothing runs", async () => {
  const b = baseBridge()
  b.handlers.plan = () => planInfo()
  b.handlers.start = () => {
    throw new Error("ValueError: an engagement is already running")
  }
  const { app, frame, key } = await boot(b)
  await app.openPlan({ target: "t", scope: "s", runbook: "full-pentest", goal: "" })
  await key("y")
  const f = await frame()
  expect(f).toContain("Not started: ValueError: an engagement is already running")
  expect(app.modal === null).toBe(true)
})

test("Cockpit: pending gate is answered with y/n, steer and cancel go to the bridge", async () => {
  const b = baseBridge()
  b.handlers.snapshot = () => snapshot({ gates: [{ phase: "exploitation", reason: "Approve unsigned JWT replay" }] })
  b.handlers.decide = (p) => ({ phase: p.phase })
  b.handlers.steer = () => ({ sent: true })
  b.handlers.cancel = () => ({ cancel_requested: true })
  const { app, frame, key, type } = await boot(b)
  app.select("eng-1")
  app.navigate("cockpit")
  let f = await frame()
  expect(f).toContain("GATE PENDING")
  expect(f).toContain("Approve unsigned JWT replay")
  await key("y")
  expect(b.called("decide")[0].params).toEqual({ engagement_id: "eng-1", phase: "exploitation", approve: true })
  await key("n")
  expect(b.called("decide")[1].params.approve).toBe(false)

  await key("s", { ctrl: true })
  await type("prioritize graphql")
  await key("return")
  expect(b.called("steer")[0].params).toEqual({ engagement_id: "eng-1", instruction: "prioritize graphql" })

  await key("c")
  expect(b.called("cancel")).toHaveLength(1)
})

test("Cockpit: a silent capture is answered with w/i/s/a, HAR path typed in", async () => {
  const b = baseBridge()
  const question = {
    question_id: "q-1", kind: "capture_silent", reason: "not_configured", detail: "no capture is configured",
    options: ["wait", "import_har", "skip", "abort"], capability: "http_traffic_analysis", target: "app.test",
    option_labels: { wait: "wait and poll the capture again", import_har: "import a HAR file from the capture directory" },
  }
  b.handlers.snapshot = () => snapshot({ questions: [question] })
  b.handlers.answer = (p) => ({ choice: p.choice })
  b.handlers.steer = () => ({ sent: true })
  const { app, frame, key, type } = await boot(b)
  app.select("eng-1")
  app.navigate("cockpit")
  const f = await frame()
  expect(f).toContain("CAPTURE SILENT")
  expect(f).toContain("not_configured")
  expect(f).toContain("wait and poll the capture again")
  await key("w")
  expect(b.called("answer")[0].params).toEqual({ engagement_id: "eng-1", question_id: "q-1", choice: "wait", value: "" })
  await key("s")
  expect(b.called("answer")[1].params.choice).toBe("skip")
  await key("i")
  await type("app.har")
  await key("return")
  expect(b.called("answer")[2].params).toEqual({ engagement_id: "eng-1", question_id: "q-1", choice: "import_har", value: "app.har" })
  expect(b.called("steer")).toHaveLength(0)
  // ctrl+s still steers while a question is pending
  await key("s", { ctrl: true })
  await type("focus on /api")
  await key("return")
  expect(b.called("steer")[0].params.instruction).toBe("focus on /api")
  expect(b.called("answer")).toHaveLength(3)
  await key("a")
  expect(b.called("answer")[3].params.choice).toBe("abort")
})

test("Cockpit: a workflow the model proposed is installed with p or rejected with x", async () => {
  const b = baseBridge()
  const proposal = { proposal_id: "login-check", name: "Login check", sha256: "abc123", max_runs: 12, capabilities: ["web_probe", "vuln_scan"], agents: 1 }
  let pending = [proposal]
  b.handlers.snapshot = () => snapshot({ proposals: pending })
  b.handlers.proposal_decide = () => {
    pending = []
    return { decision: "ok" }
  }
  const { app, frame, key } = await boot(b)
  app.select("eng-1")
  app.navigate("cockpit")
  const f = await frame()
  expect(f).toContain("WORKFLOW PROPOSED")
  expect(f).toContain("login-check")
  expect(f).toContain("12 runs")
  await key("p")
  expect(b.called("proposal_decide")[0].params).toEqual({ engagement_id: "eng-1", proposal_id: "login-check", approve: true, sha256: "abc123" })
  expect(b.called("decide")).toHaveLength(0)
  pending = [proposal]
  await key("r")
  await key("x")
  expect(b.called("proposal_decide")[1].params.approve).toBe(false)
})

test("Cockpit never shows a partial/degraded run as complete", async () => {
  const b = baseBridge()
  b.handlers.snapshot = () =>
    snapshot({
      live: true, status: "complete", outcome: "INCOMPLETE", reasons: ["port_scan via nmap = partial (2/5 operations failed)"],
      phases: [{ phase: "scanning", state: "DONE", tasks: 2, incomplete: true, problems: 1, started_at: "", finished_at: "" }],
      audit: { state: "degraded", detail: "disk full" },
    })
  b.handlers.audit = () => ({ ...auditOk, health: { state: "degraded", detail: "disk full" } })
  const { app, frame } = await boot(b)
  app.select("eng-1")
  app.navigate("cockpit")
  const f = await frame()
  expect(f).toContain("INCOMPLETE: port_scan via nmap = partial")
  expect(f).toContain("AUDIT DEGRADED: disk full")
  expect(f).toContain("PARTIAL (1 issue)")
  expect(f).toContain("ledger: DEGRADED")
  expect(f).not.toContain("complete: nothing partial")
})

test("Stream page shows tagged events and p pauses it", async () => {
  const b = baseBridge()
  let n = 0
  b.handlers.stream = () => {
    n++
    return {
      live: true, seq: n,
      events: [{ seq: n, at: "2026-12-01T03:40:44+00:00", tag: n === 1 ? "SCOPE:DENY" : "EXEC", level: n === 1 ? "error" : "info", text: n === 1 ? "Blocked 172.20.0.99:22" : "POST /graphql" }],
    }
  }
  const { app, frame, key, settle } = await boot(b)
  app.select("eng-1")
  app.navigate("stream")
  let f = await frame()
  expect(f).toContain("[SCOPE:DENY]")
  expect(f).toContain("Blocked 172.20.0.99:22")
  expect(f).toContain("following")
  await key("p")
  f = await frame()
  expect(f).toContain("PAUSED")
  const before = b.called("stream").length
  await app.pages.stream.refresh()
  await settle()
  expect(b.called("stream").length).toBe(before) // paused: no new events fetched
})

test("Audit page shows verification failure and approval records", async () => {
  const b = baseBridge()
  b.handlers.audit = () => ({
    ...auditOk,
    verification: { ok: false, records: 4, legacy_lines: 0, errors: [{ seq: 3, problem: "hash mismatch" }], head_checked: true },
    approvals: [{ phase: "exploitation", decision: "approved", actor: "operator(tui)", at: "2026-12-01T03:41:52+00:00", capabilities: ["sql_injection"] }],
  })
  const { app, frame } = await boot(b)
  app.select("eng-1")
  app.navigate("audit")
  const f = await frame()
  expect(f).toContain("ledger: FAILED verification (1)")
  expect(f).toContain("hash mismatch")
  expect(f).toContain("operator(tui)")
  expect(f).toContain("APPROVED")
})

test("a dead bridge is reported, not hidden", async () => {
  const b = baseBridge()
  const { app, frame } = await boot(b)
  for (const h of b.exits) h("bridge exited with code 1\nModuleNotFoundError: peewee")
  const f = await frame()
  expect(f).toContain("BRIDGE DOWN: bridge exited with code 1")
  expect(app.current).toBe("scope")
})

test("global keys do not fire while typing in an input", async () => {
  const b = baseBridge()
  const { app, key, type } = await boot(b)
  await key("n")
  await type("q3")
  expect(app.current).toBe("scope")
  expect(app.pages.scope.inputs.target.value).toBe("q3")
})

test("Findings page (5): issues first, unconfirmed labelled, what was not covered is on screen", async () => {
  const b = baseBridge()
  const { app, frame, key } = await boot(b)
  await key("return") // open eng-1
  await key("5")
  const f = await frame()
  expect(app.current).toBe("findings")
  expect(b.called("findings").at(-1)!.params.engagement_id).toBe("eng-1")
  expect(f).toContain("to work on 2")
  expect(f).toContain("attack surface 1")
  expect(f).toContain("Reflected XSS in q")
  expect(f).toContain("UNCONFIRMED")
  expect(f).toContain("NOT COVERED (2)")
  expect(f).toContain("vuln_scan did not run")
  expect(f).toContain("LLM off")
  // the selected finding's detail is shown with its evidence
  expect(f).toContain("owasp_checker builtin-1.0")
  expect(f).toContain('"param": "q"')
})

test("Findings page: down selects the next finding, tab switches to the attack surface", async () => {
  const { frame, key } = await boot(baseBridge())
  await key("return")
  await key("5")
  await key("down")
  let f = await frame()
  expect(f).toContain("passive candidate from captured traffic")
  await key("tab")
  f = await frame()
  expect(f).toContain("10.0.0.5:22/tcp (ssh)")
  expect(f).toContain("[attack surface 1]")
})

test("Findings page: e exports the report for the selected engagement and says where it went", async () => {
  const b = baseBridge()
  const { frame, key } = await boot(b)
  await key("return")
  await key("5")
  await key("e")
  expect(b.called("export")).toHaveLength(1)
  expect(b.called("export")[0].params).toEqual({ engagement_id: "eng-1" })
  expect(await frame()).toContain("engagements/eng-1/report.md")
})

test("Findings page: with no engagement selected it says so and calls nothing", async () => {
  const b = baseBridge()
  const { frame, key } = await boot(b)
  await key("5")
  expect(await frame()).toContain("no engagement selected")
  expect(b.called("findings")).toHaveLength(0)
  await key("e")
  expect(b.called("export")).toHaveLength(0)
})

test("Findings page: a bridge error is shown, not swallowed", async () => {
  const b = baseBridge()
  b.handlers.export = () => { throw new Error("disk full") }
  const { frame, key } = await boot(b)
  await key("return")
  await key("5")
  await key("e")
  expect(await frame()).toContain("Export failed: disk full")
})

async function toContextField(key: (n: string) => Promise<void>, type: (t: string) => Promise<void>) {
  await key("n")
  await type("http://app.test")
  await key("tab")
  await type("scope.yaml")
  for (let i = 0; i < 9; i++) await key("tab") // runbook, goal, no_llm, workflow, options, knowledge, adapters, cookie, context size
}

test("context size: the textbox accepts 24k, the line shows the share of the window, and the plan gets the number", async () => {
  const b = baseBridge()
  b.handlers.plan = () => planInfo()
  const { frame, key, type } = await boot(b)
  await toContextField(key, type)
  await type("24k")
  const f = await frame()
  expect(f).toContain("24k of 880k max")
  expect(f).toContain("2% of the 1000k window")
  expect(f).toContain("set by you")
  await key("return")
  expect(b.called("plan")[0].params.context_budget).toBe(24000)
})

test("new run form: a workflow file, its options and knowledge packs go into the plan and are listed as installed", async () => {
  const b = baseBridge()
  b.handlers.plan = () => planInfo()
  const { frame, key, type } = await boot(b)
  await key("n")
  await type("http://app.test")
  await key("tab")
  await type("scope.yaml")
  for (let i = 0; i < 4; i++) await key("tab") // runbook, goal, no_llm, workflow
  await type("~/.redops/workflows/web-recon.yaml")
  await key("tab")
  await type("web_ports=80,443  depth=2")
  await key("tab")
  await type("sqli, xss")
  const f = await frame()
  expect(f).toContain("installed workflows: web-recon")
  expect(f).toContain("knowledge packs: sqli")
  for (let i = 0; i < 3; i++) await key("tab") // adapters, cookie, context size
  await key("return")
  expect(b.called("plan")[0].params).toEqual({
    target: "http://app.test", scope: "scope.yaml", runbook: "full-pentest", goal: "", context_budget: null,
    workflow: "~/.redops/workflows/web-recon.yaml", workflow_options: ["web_ports=80,443", "depth=2"], knowledge: ["sqli", "xss"],
  })
})

test("new run form: the adapters hint line lists only capabilities with more than one installed adapter", async () => {
  const b = baseBridge()
  const { frame } = await boot(b)
  const f = await frame()
  expect(f).toContain("adapters: port_scan: rustscan (default), naabu")
})

test("new run form: typing yes in no-llm mode sends no_llm: true", async () => {
  const b = baseBridge()
  b.handlers.plan = () => planInfo()
  const { key, type } = await boot(b)
  await key("n")
  await type("http://app.test")
  await key("tab")
  await type("scope.yaml")
  for (let i = 0; i < 3; i++) await key("tab") // runbook, goal, no_llm
  await type("yes")
  for (let i = 0; i < 6; i++) await key("tab") // workflow, options, knowledge, adapters, cookie, context size
  await key("return")
  expect(b.called("plan")[0].params).toEqual({
    target: "http://app.test", scope: "scope.yaml", runbook: "full-pentest", goal: "", context_budget: null,
    no_llm: true,
  })
})

test("new run form: leaving no-llm mode blank sends nothing, and an unrecognised value is refused", async () => {
  const b = baseBridge()
  b.handlers.plan = () => planInfo()
  const { frame, key, type } = await boot(b)
  await toContextField(key, type)
  await key("return")
  expect(b.called("plan")[0].params).not.toHaveProperty("no_llm")

  const b2 = baseBridge()
  const { key: key2, type: type2, frame: frame2 } = await boot(b2)
  await key2("n")
  await type2("http://app.test")
  await key2("tab")
  await type2("scope.yaml")
  for (let i = 0; i < 3; i++) await key2("tab") // runbook, goal, no_llm
  await type2("maybe")
  for (let i = 0; i < 6; i++) await key2("tab") // workflow, options, knowledge, adapters, cookie, context size
  await key2("return")
  expect(await frame2()).toContain("type yes or leave empty")
  expect(b2.called("plan")).toHaveLength(0)
})

test("new run form: an adapter pin and a session cookie go into the plan", async () => {
  const b = baseBridge()
  b.handlers.plan = () => planInfo()
  const { key, type } = await boot(b)
  await key("n")
  await type("http://app.test")
  await key("tab")
  await type("scope.yaml")
  for (let i = 0; i < 7; i++) await key("tab") // runbook, goal, no_llm, workflow, options, knowledge, adapters
  await type("port_scan=naabu")
  await key("tab")
  await type("PHPSESSID=abc123")
  await key("tab")
  await key("return")
  expect(b.called("plan")[0].params).toEqual({
    target: "http://app.test", scope: "scope.yaml", runbook: "full-pentest", goal: "", context_budget: null,
    tool_pins: ["port_scan=naabu"], cookie: "PHPSESSID=abc123",
  })
})

test("new run form: leaving adapters and cookie blank sends neither", async () => {
  const b = baseBridge()
  b.handlers.plan = () => planInfo()
  const { key, type } = await boot(b)
  await toContextField(key, type)
  await key("return")
  const params = b.called("plan")[0].params
  expect(params).not.toHaveProperty("tool_pins")
  expect(params).not.toHaveProperty("cookie")
})

test("context size: up and down slide the value inside the model's limits", async () => {
  const b = baseBridge()
  const { frame, key, type } = await boot(b)
  await toContextField(key, type)
  await key("up") // one step is 5% of the range (43,900), from the automatic 32,000
  let f = await frame()
  expect(f).toContain("76k of 880k max")
  for (let i = 0; i < 40; i++) await key("up")
  f = await frame()
  expect(f).toContain("880k of 880k max")
  for (let i = 0; i < 60; i++) await key("down")
  f = await frame()
  expect(f).toContain("2,000 of 880k max")
})

test("context size: a number above the window is clamped to the largest the model allows", async () => {
  const b = baseBridge()
  b.handlers.plan = () => planInfo()
  const { frame, key, type } = await boot(b)
  await toContextField(key, type)
  await type("5000k")
  expect(await frame()).toContain("clamped from 5000k")
  await key("return")
  expect(b.called("plan")[0].params.context_budget).toBe(880000)
})

test("context size: text that is not a number is refused before any plan is built", async () => {
  const b = baseBridge()
  b.handlers.plan = () => planInfo()
  const { frame, key, type } = await boot(b)
  await toContextField(key, type)
  await type("lots")
  expect(await frame()).toContain("is not a number of tokens")
  await key("return")
  expect(b.called("plan")).toHaveLength(0)
})

test("cockpit: b changes the context size of the running engagement", async () => {
  const b = baseBridge()
  b.handlers.set_context_budget = (p: any) => ({ tokens: p.tokens, clamped: false, previous: null, floor: 2000, ceiling: 880000 })
  const { app, frame, key } = await boot(b)
  await key("return")
  expect(app.current).toBe("cockpit")
  expect(await frame()).toContain("Context: auto")
  await key("b")
  await key("up") // 32k -> one step up
  await key("return")
  const call = b.called("set_context_budget")[0]
  expect(call.params.engagement_id).toBe("eng-1")
  expect(call.params.tokens).toBe(75900)
  expect(await frame()).toContain("applied from the next step")
})
