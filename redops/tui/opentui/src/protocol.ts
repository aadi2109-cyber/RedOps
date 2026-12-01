// Client for the Python bridge (redops/tui/bridge.py): one JSON object per line over stdin/stdout.

export type PushHandler = (name: string, data: any) => void

export interface Bridge {
  call<T = any>(method: string, params?: Record<string, unknown>): Promise<T>
  onPush(handler: PushHandler): void
  onExit(handler: (reason: string) => void): void
  close(): void
}

export class ProcessBridge implements Bridge {
  private proc: ReturnType<typeof Bun.spawn>
  private nextId = 1
  private pending = new Map<number, { resolve: (v: any) => void; reject: (e: Error) => void }>()
  private pushHandlers: PushHandler[] = []
  private exitHandlers: Array<(reason: string) => void> = []
  private stderrTail: string[] = []
  private closed = false

  constructor(python = process.env.REDOPS_PYTHON || "python3", cwd?: string) {
    this.proc = Bun.spawn([python, "-m", "redops.tui.bridge"], {
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
      env: process.env,
      cwd,
    })
    void this.readStdout()
    void this.readStderr()
    void this.proc.exited.then((code) => this.finish(`bridge exited with code ${code}`))
  }

  private async readStdout() {
    const decoder = new TextDecoder()
    let buf = ""
    for await (const chunk of this.proc.stdout as AsyncIterable<Uint8Array>) {
      buf += decoder.decode(chunk, { stream: true })
      let nl: number
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl).trim()
        buf = buf.slice(nl + 1)
        if (line) this.dispatch(line)
      }
    }
  }

  private async readStderr() {
    const decoder = new TextDecoder()
    for await (const chunk of this.proc.stderr as AsyncIterable<Uint8Array>) {
      for (const l of decoder.decode(chunk).split("\n")) if (l.trim()) this.stderrTail.push(l)
      this.stderrTail = this.stderrTail.slice(-20)
    }
  }

  private dispatch(line: string) {
    let msg: any
    try {
      msg = JSON.parse(line)
    } catch {
      return // not protocol; the bridge routes stray prints to stderr, so this should not happen
    }
    if (msg.push) {
      for (const h of this.pushHandlers) h(msg.push, msg.data)
      return
    }
    const p = this.pending.get(msg.id)
    if (!p) return
    this.pending.delete(msg.id)
    if (msg.error !== undefined) p.reject(new Error(String(msg.error)))
    else p.resolve(msg.result)
  }

  private finish(reason: string) {
    if (this.closed) return
    this.closed = true
    const detail = this.stderrTail.length ? `${reason}\n${this.stderrTail.slice(-5).join("\n")}` : reason
    for (const [, p] of this.pending) p.reject(new Error(detail))
    this.pending.clear()
    for (const h of this.exitHandlers) h(detail)
  }

  call<T = any>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    if (this.closed) return Promise.reject(new Error("bridge is not running"))
    const id = this.nextId++
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, { resolve, reject })
      const sink = this.proc.stdin as { write(data: string): unknown; flush(): unknown }
      sink.write(JSON.stringify({ id, method, params }) + "\n")
      sink.flush()
    })
  }

  onPush(handler: PushHandler) {
    this.pushHandlers.push(handler)
  }

  onExit(handler: (reason: string) => void) {
    this.exitHandlers.push(handler)
  }

  close() {
    if (this.closed) return
    try {
      void this.call("shutdown").catch(() => {})
    } catch {}
    setTimeout(() => {
      if (!this.closed) this.proc.kill()
    }, 1500).unref?.()
  }
}
