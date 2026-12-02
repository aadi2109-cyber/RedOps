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

**Limits.** Analysis is regex plus a light statement tokenizer, not a JavaScript parser: DOM XSS findings are candidates (confidence LOW) and flows longer than one variable hop, or across files, are missed. Minified bundles report line 1. Brotli-encoded responses are skipped (as in the traffic analyzer). Extracted endpoints are stored in the index for the endpoint model (workstream 2) but are not yet fed to `web_param_discovery`. Large bodies are read from the `requests` query's `raw` field; Caido's separate body download is not used. Neither source has been run against a real `caido-cli` instance or real application traffic; the Caido path is tested against a local fake GraphQL server only.

## Not done yet

- Not part of any runbook objective chain, so no runbook runs it automatically; it needs an explicit task. Choosing where it belongs (for example after `web_path_discovery` in `web-surface`) is a product decision.
- RedOps does not start, stop or configure Caido, and does not route its own scanners through it.
- No request replay or active tests; this is analysis only.
