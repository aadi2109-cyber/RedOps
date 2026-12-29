# Host fan-out and HTTP probing

## Host fan-out

Subdomain enumeration (`subfinder`, `amass`) and DNS resolution (`dnsx`) find hosts. Fan-out is what
acts on them. It runs **once per objective**, after the objective's own capabilities, when

- the target is a domain,
- the objective names `port_scan`, and
- the engagement target's own `port_scan` completed (otherwise one line is logged and nothing happens).

Both execution paths call it: the graph walk (`--no-llm`) and the CyberAgent path.

For every discovered host, in a stable (sorted) order, there is exactly one decision:

| Decision | Reason | Result |
| --- | --- | --- |
| scheduled | in scope and DNS gave an address (or DNS did not run) | runs the per-host steps |
| skipped | the scope gate rejects the host, or it is explicitly denied | `out_of_scope_host` finding, never touched |
| skipped | it resolves into a denied CIDR range | `out_of_scope_host` finding, never touched |
| skipped | DNS ran and returned no address | logged only |
| skipped | already scanned by an earlier fan-out | logged only |

There is **no cap** on the number of hosts. The cost is time (hosts are scanned one after another), and the
operator can abort as usual.

Per scheduled host, the steps run in this order, each only if the objective names it:

1. `port_scan` against the host. If it fails, the host's remaining steps are skipped.
2. `http_probe` on the host's open ports.
3. `web_path_discovery` on the ports that may speak HTTP (service `http*` or unidentified). Skipped if there are none.
4. `web_param_discovery` on that host's discovered paths. Skipped if there are none.

Each step is a normal task through `ExecutionEngine`: scope, port allow-list, opsec ceiling, prerequisites and gates
are decided there, and every task is in the ledger. Vulnerability scanning of discovered hosts is not part of fan-out
yet.

### What is logged

- Log lines with prefix `[HostFanout]`: the totals, each skipped host with its reason and the tools that found it,
  and each step's status.
- A `HostFanout` event and a `host_fanout` ledger record per decision (host, decision, reason, sources, resolved
  addresses).
- `out_of_scope_host` findings (listed with the attack surface in the handoff report).
- A `host_fanout` capability summary the agent sees in its context.
- A failed per-host step is listed under **Not covered** (`port_scan on <host>`) and the run ends `partial`.

## `http_probe` (httpx)

Needs ProjectDiscovery's `httpx` on `PATH`. The Python package of the same name also installs an `httpx` command,
but it rejects `-version`, so tool discovery reports it as not installed.

It probes `<host>:<port>` for each open port found by the port scan (default port 80 when none were found) and reports
`web_host` findings with the URL, status, title, web server, content type and detected technologies. Any open port is
probed, not just those named `http`, so a web interface on an unusual port (an admin page on 8123) is found.
Redirects are followed only within the same host, a result for any other host is ignored, and the update check is off.
