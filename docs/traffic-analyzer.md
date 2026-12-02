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
| `no_new_traffic` | Caido has nothing newer than the saved cursor for the silence threshold, or every request in an imported HAR file was already analyzed in this engagement. |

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

## Client asset store (`client_asset_analysis`)

A second passive capability, `client_asset_analysis` (adapter `asset_analyzer`), keeps the target's client-side files and analyzes them. It reads the same operator-configured sources as `traffic_analyzer` (`har_path` in the capture directory, or Caido from the environment) and sends nothing to the target.

**What is kept.** 2xx responses from the target host and its subdomains whose type is HTML, JavaScript, CSS or a source map (`.map`), with whole bodies up to 5 MB each (not the 256 KB the traffic analyzer reads). From Caido it uses `CaidoSource.fetch_assets` (same host filter, pages of 25 because each page now carries full bodies). Third-party scripts and stylesheets that an in-scope page loads are indexed (URL, whether the tag has an `integrity` attribute) but their bodies are never fetched or kept.

**Where.** Files are written under `REDOPS_ASSET_DIR` (default `./data/assets`, git-ignored), one directory per engagement, named by the SHA-256 of what is written. Directories are 0700 and files 0600. The index is the `k_assets` table in the kernel store (migration kernel v4): URL, host, kind, content type, hash of the original, hash of the stored copy, size, version, first and last seen, and the endpoints extracted from the file. A URL that serves different content gets a new version row; the same content is not stored or reported again within the engagement. `AssetStore.delete_engagement` removes an engagement's rows and files.

**Masked at rest.** `AssetStore.put` masks secrets itself before writing, so the original text cannot be stored: vendor keys and tokens (the traffic analyzer's set plus Stripe, SendGrid, Twilio, Mailgun, GitLab, npm, Azure storage), whole PEM private key blocks, high-entropy values assigned to names like `apiKey`/`secret`/`token`, credentials in comments, `Bearer`/`Basic` tokens and URL credentials. Each becomes a preview such as `AKIA…[20 chars]`. The index keeps the hash of the original so a change is still detected. Nothing in the store is executed, imported or rendered.

**Caps.** 5 MB per file; 500 MB per engagement (`REDOPS_ASSET_MAX_ENGAGEMENT_MB`). Over the engagement cap a file is analyzed and indexed but not written. At most 64 MB of asset text is held between analysis and storage in one run; past that, files are analyzed but not stored and the run says so.

**What it reports.** Two finding types:

- `exposed_secret`: one finding per distinct secret (deduplicated across files by a hash fingerprint), with a masked preview, line and confidence. Vendor matches are high severity; Google API keys are low (often public by design); name-plus-entropy matches are medium with LOW confidence.
- `client_side_vulnerability`: DOM XSS candidates (a source such as `location.hash`, `document.URL`, `window.name` or message `e.data` in the same statement as a sink such as `innerHTML`, `eval`, `document.write`, `setTimeout(string)`, jQuery `.html()`, `location =`, or one hop through a `var`/`let`/`const`); `message` listeners with no origin check; `postMessage(..., "*")`; tokens kept in `localStorage`/`sessionStorage`; source map references and served source maps; internal hosts and private addresses in client code; third-party scripts and stylesheets without Subresource Integrity; external `target=_blank` links without `rel=noopener`; inline scripts under a CSP that allows `'unsafe-inline'` without nonces or hashes.

Findings carry masked snippets only (offsets are mapped onto the masked text, so a snippet cannot cut into a secret).

**Runbooks and the operator.** `client_asset_analysis` runs in the same last objective as `http_traffic_analysis` (`obj-traffic-analysis`, after the surface and vulnerability objectives in `web-surface` and `api-audit`). A missing capture, an unreadable source, or a capture with no request for the target raises `CaptureSilent` and the operator is asked (wait, import a HAR, skip, abort), as for the traffic analyzer. The asset analyzer does not poll through the silence window itself (the traffic analyzer, which runs first, already waited). The operator's answer carries over inside the objective: an imported HAR is used by both capabilities, and a skip skips both, so the operator is asked once. A capture that has traffic for the target but no JS, CSS or HTML is not silent; the run warns and finds nothing.

**Limits.** Analysis is regex plus a light statement tokenizer, not a JavaScript parser: DOM XSS findings are candidates (confidence LOW) and flows longer than one variable hop, or across files, are missed. Minified bundles report line 1. Brotli-encoded responses are skipped (as in the traffic analyzer). Extracted endpoints are stored in the index for the endpoint model (workstream 2) but are not yet fed to `web_param_discovery`. Large bodies are read from the `requests` query's `raw` field; Caido's separate body download is not used. Neither source has been run against a real `caido-cli` instance or real application traffic; the Caido path is tested against a local fake GraphQL server only.

## Continuous analysis and the endpoint model

A task is finite, so "continuous" is repeated short runs that resume where the last one stopped.

- **Incremental reads.** With Caido, `CaidoSource.fetch_since(host, cursor)` reads only requests after the saved GraphQL cursor. The cursor, the ids of analyzed requests (Caido's request id, or a hash of a HAR entry) and the keys of findings already reported are saved per engagement in one transaction (`k_traffic_state`, `k_traffic_seen`, `k_traffic_reported`). A restart does not reprocess requests or report a finding twice. A cursor Caido rejects is retried once from the start; the seen ids stop double counting.
- **Watching.** Before any new request arrives the run waits the silence threshold, then asks the operator (`no_traffic_for_target` the first time, `no_new_traffic` once there is history). Once traffic flows it keeps polling until the capture has been silent for the threshold or `REDOPS_CAPTURE_WATCH_S` (default 600 s) has passed, then reports and ends. Re-running it (a runbook re-run, or the operator choosing wait) continues from the cursor.
- **Endpoint model** (`core/endpoint_model.py`, table `k_endpoints`). One entry per `method + host + normalized path` (`/users/123` becomes `/users/{id}`): parameters (location, name, value shapes such as numeric, uuid, url, email, boolean), which identities called it with which status codes, and per object id which identities got which status and a hash of the response. Values are never stored: object ids and response bodies are kept as short HMAC hashes with a random per-engagement salt. The model is bounded (5,000 endpoints, 500 objects and 64 parameters per endpoint).
- **Identities.** `identities.json` in the capture directory (or `REDOPS_TRAFFIC_IDENTITIES`, which must also be inside it) names two or more identities by credential, for example `{"identities": [{"name": "userA", "bearer": "<token>"}, {"name": "userB", "cookie": "sessionid=<value>"}, {"name": "admin", "role": "admin", "basic": "<base64>"}]}`; `api_key` is `"<header>:<value>"`. Credentials are hashed when the file is read and are not kept. Requests are matched by credential hash. Without the file, or with unmatched credentials, every distinct credential becomes an unlabelled `cred:<hash>` identity and results are low confidence. A bad file is ignored with a warning, never fatal. The LLM cannot set it.

### Detections (all passive candidates)

Findings carry `confidence` (LOW, MEDIUM, HIGH) and `needs_confirmation: true`; the report marks them "passive candidate". Evidence holds parameter names, identity labels, statuses, value shapes and hashes, never a value, credential or token, and URLs name the route (`/orders/{id}`), not an object.

| Type | Check | What it looks for |
|---|---|---|
| `idor_candidate` | `idor_cross_identity` | Two non-admin named identities got 2xx for the same object id (HIGH when the responses match). Unlabelled credentials give LOW. |
| `idor_candidate` | `idor_object_enumeration` | One identity (or none) read 5 or more different objects on one endpoint. LOW. |
| `access_control_issue` | `unauthenticated_access` | 2xx without credentials on an endpoint that answers 401/403 to other requests. |
| `access_control_issue` | `admin_route_unauthenticated`, `admin_route_low_privilege` | `/admin`, `/internal`, `/manage`, `/actuator` and similar answered 2xx without credentials, or to a named non-admin identity. |
| `access_control_issue` | `inconsistent_authorization`, `method_override_header`, `role_field_in_request` | Same-role identities get different answers; `X-HTTP-Method-Override`; `role`, `isAdmin`, `user_id` and similar fields in write requests (mass assignment). |
| `ssrf_candidate` | `ssrf_parameter` | A parameter whose value is a URL, host or IP, named like `url`, `callback`, `webhook`, `image`, `host`; HIGH severity for cloud metadata addresses, loopback/private addresses and `file://`, `gopher://` and similar schemes. |
| `web_vulnerability` | `open_redirect`, `jwt_alg_none`, `jwt_without_expiry`, `missing_csrf_protection`, `graphql_introspection_enabled`, `forwarded_host_reflected` | Redirect to a host given in a parameter; unsigned or non-expiring JWTs; state-changing cookie-authenticated requests with no CSRF token (not when every cookie is SameSite Lax/Strict in the capture); an introspection query answered with a schema; `X-Forwarded-Host` reflected. |

IDOR and access-control results come from what the capture happens to hold: a missing request is not evidence of a missing flaw, and a finding is not proof of one.

## Not done yet

- **Nothing is confirmed.** There is no request replay, so an IDOR, access-control or SSRF candidate stays a candidate. Replaying a modified request would go through the scoped HTTP client and the exploitation gate and is a separate piece of work.
- **Not run against real traffic.** The checks are tested on synthetic exchanges and a local fake Caido, and the thresholds (enumeration at 5 objects, the admin-route and SSRF name lists) are untuned. Expect false positives on real applications, especially `inconsistent_authorization`, `missing_csrf_protection` and HTML-only admin routes, and misses where ids are opaque or the app uses non-standard auth headers or POST-body RPC.
- Path normalization treats numeric, UUID, long hex and token-like segments as ids; slugs are not recognised, so `/posts/my-title` is its own endpoint.
- Identity matching reads `Authorization`, common API-key headers and session-like cookies only.
- The endpoint model grows with the capture; `TrafficStateStore.delete_engagement` exists but no command calls it yet.
- Not verified against a real `caido-cli`: the Caido path is tested against a fake GraphQL server built from Caido's published schema.
- RedOps does not start, stop or configure Caido, and does not route its own scanners through it.
- No request replay or active tests; this is analysis only.
