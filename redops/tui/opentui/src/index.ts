import { run } from "./app"
import { ProcessBridge } from "./protocol"

const bridge = new ProcessBridge()
await run(bridge)
