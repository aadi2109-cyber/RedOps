# HTTP traffic analyzer

RedOps had no way to look at HTTP traffic that a human or tool already captured through an intercepting proxy. The `http_traffic_analysis` capability (adapter `traffic_analyzer`) adds that. It is **passive**: it reads captured exchanges and sends nothing to the target (`opsec_min=SILENT`, `requires_network=False`).

## Sources

| Source | How it is configured | Notes |
|---|---|---|
| Caido (`caido-cli`) | `REDOPS_CAIDO_URL` (default `http://127.0.0.1:8080`) and `REDOPS_CAIDO_TOKEN` | One read-only GraphQL `requests` query, paged 100 at a time, at most 50 pages (5,000 requests) per run, filtered with HTTPQL `req.host.cont:"<target>"`. |
| HAR file | task option `har_path` | Caido, Burp, ZAP, mitmproxy and browsers export HAR. |

Start Caido headless with `caido-cli --listen 127.0.0.1:8080 --no-open`, point the browser or tool at its proxy listener, then run the capability. `REDOPS_CAIDO_TOKEN` is a Caido access token (`Authorization: Bearer`), obtained through Caido's own login flow; RedOps does not log in for you.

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

- Not part of any runbook objective chain, so no runbook runs it automatically; it needs an explicit task. Choosing where it belongs (for example after `web_path_discovery` in `web-surface`) is a product decision.
- RedOps does not start, stop or configure Caido, and does not route its own scanners through it.
- No request replay or active tests; this is analysis only.
