# HTTP traffic analyzer

RedOps had no way to look at HTTP traffic that a human or tool already captured through an intercepting proxy. The `http_traffic_analysis` capability (adapter `traffic_analyzer`) adds that. It is **passive**: it reads captured exchanges and sends nothing to the target (`opsec_min=SILENT`, `requires_network=False`).

## Sources

| Source | How it is configured | Notes |
|---|---|---|
| Caido (`caido-cli`) | `REDOPS_CAIDO_URL` (default `http://127.0.0.1:8080`) and `REDOPS_CAIDO_TOKEN` | One read-only GraphQL `requests` query, paged 100 at a time, at most 50 pages (5,000 requests) per run, filtered with HTTPQL `req.host.cont:"<target>"`. |
| HAR file | task option `har_path`, or the operator's answer to a silent-capture question | Caido, Burp, ZAP, mitmproxy and browsers export HAR. |

Start Caido headless with `caido-cli --listen 127.0.0.1:8080 --no-open`, point the browser or tool at its proxy listener, then run the capability. `REDOPS_CAIDO_TOKEN` is a Caido access token (`Authorization: Bearer`), obtained through Caido's own login flow; RedOps does not log in for you.

## Runbooks

`web-surface` and `api-audit` run it as their last objective (`obj-traffic-analysis`) for domain, IP and URL targets, after the active objectives, so a capture that is waiting on the operator never holds them up. It is not used for CIDR or ASN targets, which have no single host to filter a capture on. The capability is in phase `vuln_analysis`, which both runbooks gate: if the operator declines that gate, the analyzer does not run either.

With an LLM configured, this objective is not handed to the model: the CyberAgent runs its capability directly (`_FIXED_OBJECTIVE_CAPABILITIES`), and the model cannot pick the analyzer during other objectives (it is not in the tool list and has no option keys). If the operator skips it, the objective is recorded as `SKIPPED`, not failed.

## When the capture is silent: the operator is asked

The analyzer never records a quiet failure when it has nothing to analyze. It raises `CaptureSilent` (`core/operator_input.py`), the engine publishes a `CaptureSilent` event and the operator is asked. The reasons are:

| Reason | When |
|---|---|
| `not_configured` | No HAR file and no `REDOPS_CAIDO_URL`. Asked at once. |
| `no_traffic_for_target` | Caido has no request for the target after the silence threshold (polling it meanwhile), or the HAR file has none. |
| `source_error` | Caido unreachable or refusing the token, or the HAR file is unreadable. Asked at once. |
| `no_new_traffic` | Reserved for continuous polling (reads only requests newer than its cursor). |

The options are **wait** (poll the capture again for another threshold window), **import a HAR file** (path resolved inside `REDOPS_CAPTURE_DIR`; the analyzer re-runs on it), **skip** the analyzer for this run, or **abort** the engagement. Only the task that asked waits; it waits until the operator answers, the engagement is cancelled or aborted, or the engine shuts down. Nothing is skipped on the engine's own decision.

Settings (environment or `config.yaml`): `REDOPS_CAPTURE_SILENCE_THRESHOLD_S` (default 120 seconds) and `REDOPS_CAPTURE_POLL_INTERVAL_S` (default 10). Polling reads Caido on loopback only, never the target. The adapter's time budget is the threshold plus 120 seconds.

Where the question shows up:

- **CLI** (`redops start`): a prompt with `[w]ait / [i]mport HAR / [s]kip / [a]bort`; `i` then asks for the path. Without a terminal the answer is `skip`, recorded under the actor `non-interactive (no terminal)`.
- **TUI**: a "CAPTURE SILENT" block on the Cockpit with keys `w`, `i` (type the path, Enter), `s`, `a`, a toast, and `ASK:PENDING` / `ASK:ANSWERED` lines on the Stream. Bridge method `answer(engagement_id, question_id, choice, value)`.
- **Callers of `runtime.run_engagement` that pass no `question_handler`**: answered `skip` under the actor `unattended (no question handler)`.

Every question and answer is written to the audit ledger (`operator_question`, `operator_answer`: question id, reason, choice, actor, HAR path) and published as `CaptureSilent` / `OperatorAnswered`. A skipped analyzer is shown as `SKIPPED by operator` and the run's verdict is `INCOMPLETE` ("skipped by the operator"). Each poll attempt is also a `tool_operation` ledger entry (status `awaiting_operator` for the ones that asked).

## What it reports

All findings are type `web_vulnerability`, deduplicated per host (with an `occurrences` count):

- Missing CSP, `X-Content-Type-Options`, `Referrer-Policy`, clickjacking protection, HSTS (HTML responses only; HSTS only over HTTPS).
- Server and technology version disclosure (`Server`, `X-Powered-By`, `X-AspNet-Version`).
- Cookies missing `Secure` / `HttpOnly` / `SameSite` (session-like names rate higher).
- CORS that mirrors the request `Origin` (or `null`) with credentials; wildcard CORS as low.
- Sensitive-looking query parameters (`token`, `password`, `api_key`, ...).
- Credentials sent over plain HTTP (Basic/Bearer header, password field in a body).
- Secrets in response bodies (AWS keys, private keys, GitHub/Slack/Google tokens, JWTs).
- Stack traces in 5xx responses.

## Safety properties (each has a test)

- **Operator-chosen sources only.** The LLM has no option keys for this capability (`LLM_OPTION_KEYS` has no entry), so it cannot pick a file, URL or token.
- **Capture directory confinement.** `har_path` must resolve (symlinks included) to a `.har`/`.json` file under `REDOPS_CAPTURE_DIR` (default `./captures`), at most 50 MB. `sanitize_options` drops anything else.
- **Caido stays local.** `REDOPS_CAIDO_URL` must be loopback unless `REDOPS_CAIDO_ALLOW_REMOTE=1`; no URL credentials. The token is only sent as a header and never appears in findings, errors or output. The HTTPQL host filter only accepts `[A-Za-z0-9.-]`.
- **Target only.** Only exchanges for the task's target host or its subdomains are analyzed; third-party traffic in a capture is counted as skipped and never reported.
- **No secrets in findings.** Evidence holds parameter names, header names and masked previews (`AKIA…[20 chars]`), never the value.
- **Bounded input.** Bodies are read up to 256 KB each; a malformed HAR entry is skipped, not fatal.

## Not done yet

- One-shot: each run reads a snapshot of the capture. Continuous polling with a saved cursor (and the `no_new_traffic` reason) is the next workstream.
- Not verified against a real `caido-cli`: the Caido path is tested against a fake GraphQL server built from Caido's published schema.
- RedOps does not start, stop or configure Caido, and does not route its own scanners through it.
- No request replay or active tests; this is analysis only.
