# Inspect - Website Inspection Tool (MVP v0.1.0)

A real scanner, not a report generator. You give it a URL; a server-side engine fetches the page,
measures what can be measured, tests a set of links, and produces a report with severity, impact,
a plain explanation and the fix for each problem - in English and Arabic, printable to PDF.

**No dependencies. No paid APIs. No accounts. No database.**
`node server.js` and open `http://127.0.0.1:8787`.

---

## 1. Why there is a server at all

A browser page cannot scan another site. CORS blocks reading the response body, and a page cannot see
response headers, the TLS certificate, the real server timing or the status of a link on another domain.
Any "client-only scanner" either lies about the numbers or is a wrapper around someone else's paid API.

So the engine runs in Node and the browser only renders what the engine measured. That is the whole
architecture: `public/` (dumb UI) + `server.js` (one endpoint) + `lib/` (the scanner).

## 2. Run it

```bash
cd wit
node server.js            # http://127.0.0.1:8787
PORT=9000 node server.js  # different port
HOST=0.0.0.0 node server.js   # reachable from your phone on the same wifi
WIT_ALLOWLIST=mysite.com node server.js   # private preview: only these domains can be scanned
SCAN_LIMIT_PER_HOUR=30 node server.js     # per-IP quota
SCAN_DEADLINE_MS=40000 node server.js     # hard ceiling for one whole scan
```

Requires Node 18+ (built and tested on Node 22). Nothing to install.

Scan from the command line, without the interface:

```bash
node test/scan-cli.js https://example.com        # human summary
node test/scan-cli.js https://example.com --json # full report JSON
```

## 3. What the engine actually measures

Every finding carries a `basis`:

- **measured** - read from a real HTTP response, TLS certificate or DNS answer during this scan.
- **inferred** - derived from the HTML the server returned. Correct about the markup, but not the same
  as watching a browser.
- **not tested** - printed as a limit, never guessed.

| Area | Measured today | Basis |
| --- | --- | --- |
| Speed | TTFB, connect and TLS timing, HTML weight, content-encoding, HTTP version, redirect chain, render-blocking scripts/stylesheets in the head | measured / inferred |
| Assets | Up to 8 assets fetched for real: bytes, content-type, cache-control, compression | measured |
| Links | Up to 8 internal + 4 external links actually requested; HTTP 4xx/5xx separated from "did not answer" | measured |
| Technical SEO | title, meta description, H1 count, heading order, canonical, robots meta, html lang, viewport, Open Graph, JSON-LD, visible word count, robots.txt, sitemap | measured / inferred |
| Security exposure | HTTPS, HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, cookie Secure/HttpOnly, TLS version, certificate expiry, mixed content, server banner, http form actions | measured / inferred |
| UX + accessibility | viewport rules and zoom blocking, fixed-width viewport, image alt text, image dimensions, form labels, main landmark, inline font sizes under 12px | inferred |

Deliberately **not** measured (and said so in every report): rendered layout, LCP/CLS/INP, colour
contrast, tap-target sizes, screen-reader behaviour, anything behind a login, page-level rankings,
backlinks. Those need a headless browser, field data or a paid index - see `STATUS.md` for the plan.

## 4. The scoring model, in full

Each category starts at 100 and loses points per problem:

| Severity | Deduction |
| --- | --- |
| critical | 10 |
| high | 6 |
| medium | 3 |
| low | 1 |
| note | 0 |

The overall score is `100 - (sum of all deductions)`, floored at 0. No normalisation, no curve, no
comparison with other sites, no benchmark. The interface prints this arithmetic next to the score, and
the API returns it in `scores.formula`.

Categories: Performance, Technical SEO, Security exposure, Links, UX and accessibility.

## 5. Security model (SSRF and abuse)

The scanner fetches addresses a stranger typed, so every request passes through `lib/ssrf.js`:

- http and https only; no credentials in the URL; URL length capped.
- hostnames resolving to private, loopback, link-local, CGNAT, multicast or documentation ranges are
  refused - IPv4 and IPv6, including IPv4-mapped IPv6.
- `localhost`, `*.local`, `*.internal`, `*.lan`, `metadata.google.internal` and numeric-only hostnames
  are refused before DNS.
- ports limited to 80 and 443.
- **the connection is pinned to the address that was validated** (`lookup` override), so a second DNS
  answer cannot redirect the request into a private network (DNS rebinding).
- redirects are followed by hand, at most 5, and every hop is re-validated.
- response bodies capped at 3 MB (main page) / 600 KB (assets); request timeouts 7-15 s plus a hard
  per-request ceiling; a global scan concurrency of 3; a per-IP rate limit of 30 scans/hour.
- the server sends its own security headers (CSP, nosniff, frame-ancestors, referrer policy) and
  serves only files inside `public/`.

It does **not** actively probe for exposed files (`.env`, `.git`, backups) or run exploit payloads. That
was left out on purpose: a public scanner doing that is an attack tool.

## 6. Release check (what a security review found)

Run `node test/sec-test.js` - it starts its own servers and attacks them. Last run: **38 checks, 0 failed**.

**Handled today**

| Risk | Control | Evidence |
| --- | --- | --- |
| Loopback / private / link-local / CGNAT / metadata destinations | `assertSafe` blocks 21 address rules (IPv4 and IPv6, IPv4-mapped IPv6, decimal-IP forms) before any socket opens | 21 blocked targets pass, including `169.254.169.254`, `100.100.100.200`, `[::1]`, `[fd00::1]`, `2130706433`, `127.0.0.1.nip.io` |
| Internal hostnames | `localhost`, `*.local`, `*.internal`, `*.lan`, `metadata.google.internal`, `instance-data`, numeric-only names | blocked by name before DNS |
| DNS rebinding | the hostname is resolved, every answer checked, then the connection is **pinned to that address** (`lookup` override + `autoSelectFamily:false`), so a second answer cannot move the socket | code path in `lib/fetch.js`, pinned lookup |
| Redirect to a blocked destination | redirects are followed by hand; `assertSafe` runs again at the top of every hop | end-to-end: a public redirector pointing at port 8080/22 is refused with `blocked_port` |
| The quieter way in: asset fetches and link probes | both go through the same `safeGet` -> `assertSafe` path; no other code opens a socket | `lib/scanner.js` uses `safeGet`/`probe` only |
| Non-http schemes, credentials in the URL, odd ports | scheme allowlist, `user:pass@` refused, ports 80/443 only | 5 blocked cases pass |
| Compression bombs | every decompressor has `maxOutputLength` 8 MB; an over-size expansion is dropped, not held | a 199 KB gzip of 200 MB returns 0 bytes in 6 ms |
| Hung sockets | per-request `setTimeout` plus a hard ceiling, plus `close`/`aborted` handlers | fixed after a real hang during testing |
| Response size | 3 MB page cap, 600 KB asset cap, 64 KB link-probe cap, 16 KB header cap (Node default) | constants in `lib/fetch.js` |
| Redirect and probe volume | 5 redirects per page fetch, 2 per link probe, 8 assets + 12 links per scan | `MAX_*` constants |
| One scan never runs forever | `SCAN_DEADLINE_MS` (40 s default) aborts remaining asset/link work; the report says how many were skipped | heavy scan finishes in 7.7 s |
| Memory per scan | 3 MB + 8 x 600 KB bodies, 8 MB decompression ceiling, 3 concurrent scans | peak RSS after a heavy scan is recorded in `test/results/sec-test.json` |
| Abuse: request rate | per-IP token bucket (30/hour default), 3 concurrent scans, 4 KB request body, 20 s header timeout | 429 after quota; 6 simultaneous scans -> 3 x 200 and 3 x 503 |
| Request budget across hops | one shared counter for the whole scan (`SCAN_MAX_REQUESTS`, 40 default) spent by every request including each redirect hop | a 1-request budget refuses the second hop; a heavy scan uses 22/40 |
| Logs | only a 10-character hash of the hostname is logged, never the URL or path | `host:95d263f76e status=200 score=75 requests=21/40` |
| Private preview | `WIT_ALLOWLIST` restricts scanning to named domains (subdomains included); the interface shows a banner and refuses others in both languages | 403 + localized message |
| A certificate we could not read | TLS sessions are not reused (`maxCachedSessions: 0`) because a resumed handshake sends no certificate, and the certificate is captured on `secureConnect` rather than read off the response socket afterwards. If it still cannot be read on an https page the report says "certificate not read on this scan" under what the scan could not check; it never prints "no certificate" | ten scans of the same host in one process all report the expiry; a stubbed socket that only hands its certificate back at the handshake still reports it |
| A check that fails becoming a claim about the site | https/http is decided from the final URL only; an https address that redirects down to http is reported as a critical finding that names the hop, and a plain-http page is the only thing that can produce "no certificate" | `sec.https` fires for `http://example.com` and never for an https page, including one whose certificate could not be read |

**Missing, and the smallest change that closes it**

1. **Rate limiting is per-IP in memory.** Behind a proxy every request shares one IP, so the quota becomes global; a restart clears it. Smallest fix: trust `X-Forwarded-For` only from a known proxy, and move the counter to a shared store (Redis or the host's KV). **Needs a hosting decision.**
2. **No authentication in front of the endpoint.** Anyone who finds it can spend its CPU. Smallest fix: a reverse proxy with basic auth or a signed link, or a Cloudflare Access rule. **Needs a hosting decision.**
3. **TLS and DNS policy is per-host**: there is no allow/deny list of third-party services, so a scan can reach any public host on 80/443. Smallest fix before a wide launch: a robots check on the main page and a published takedown contact.
4. **The scanner can still reach any public host on 80/443**, including third-party admin panels. Inherent to a public scanner; mitigations are the rate limit, the honest user agent and robots.txt respect for link sampling. A public launch should also check robots.txt for the main page and publish a takedown contact.
5. **`probe()` reads the body of every link it checks** (capped at 64 KB). A HEAD-then-GET fallback would halve the traffic; politeness, not security.

## 7. API

`POST /api/scan` with `{"url": "example.com"}` returns `application/x-ndjson`, one JSON object per line:

```json
{"type":"progress","stage":"fetch","pct":12,"message":{"en":"Requesting the page","ar":"..."}}
{"type":"report","report":{ ... }}
```

or `{"type":"error","code":"blocked_ip","message":"...","hint":"..."}`.
Codes: `empty`, `bad_url`, `bad_scheme`, `credentials`, `blocked_host`, `blocked_ip`, `blocked_port`,
`dns_failed`, `too_many_redirects`, `http_error`, `scan_failed`.

`GET /api/health` -> `{ok, version, uptime, active, limitPerHour}`.

## 8. Real test results (12 Dec 2026, from this machine)

| Site | Score | Deducted | What it found |
| --- | --- | --- | --- |
| gov.uk | 94 | 6 | 1 link did not answer, HTTP/1.1, no Open Graph, no structured data |
| lapetiteboulange.com | 75 | 25 | 1 render-blocking script, 108-char title, 217-char description, no HSTS, no CSP, clickjacking possible, no main landmark, 4 links did not answer |
| bbc.com/news | 69 | 31 | 2 canonical tags, 21 images without alt, 375 KB HTML, 10 links did not answer, no CSP |
| example.com | 60 | 40 | no meta description, no H1, 14-char title, no canonical, 27 words, no HSTS/CSP |
| drudgereport.com | 27 | 73 | 1 critical, 5 high: no mobile viewport, plain HTTP, mixed content, no compression, no description |

Full JSON for each scan is in `test/results/`, the interface screenshots and PDFs are in `test/shots/`.

What went wrong during testing, and was fixed:

1. Requests could hang forever when a socket closed without `end` or `error` - the scan froze at 66%.
   Fixed with a hard per-request ceiling and `close`/`aborted` handlers. This is why every scan now
   either finishes or returns an error.
2. Node 20+ asks the DNS lookup for all addresses; the pinned lookup returned the wrong shape and every
   request failed with `ERR_INVALID_IP_ADDRESS`. Fixed.
3. The first version called any non-200 link "broken". A blocked or timed-out request is not a broken
   link, so failures are now split into "returns an error page" (measured) and "did not answer our
   request" (which may be the site blocking scanners).
4. A `1 script(s)` plural bug and a duplicated print title were fixed in the interface.

## 9. What is not built yet

- No accounts, no saved history, no shareable report link (the report lives in the tab; the PDF is the
  artifact). This is the first thing to add when it becomes a product.
- No headless browser, so no rendered-layout checks, no LCP/CLS, no contrast.
- No crawl: one page per scan, plus a sample of links.
- No server-side PDF: "Download PDF" uses the browser's print engine against a dedicated print
  stylesheet (A4, cover with your name and the client's, findings, limits, method). That keeps the
  deployment free of Chromium; a real PDF service is a paid component.
- No queue: 3 concurrent scans, then 503.

## 10. Deploying it for free - the decision that is not mine to make

The engine needs a long-running Node process that can make outbound requests, hold a socket for up to
~20 s, and resolve DNS. That rules out static hosting (GitHub Pages, Netlify static) entirely.

Options, with the trade-offs as they stand today. **Free-tier terms change often and I could not verify
current numbers from this machine - treat these as the shortlist to check, not as quotes.**

| Option | Shape | Why it could work | What it costs / hurts |
| --- | --- | --- | --- |
| **Render free web service** | long-running Node | `node server.js` runs unchanged; free TLS; deploy from a repo | spins down after ~15 min idle (first scan waits ~30-60 s), 750 h/month, 512 MB RAM |
| **Oracle Cloud Always Free VM** | a real VM | full control, real DNS, no cold start, free indefinitely | needs a card for identity verification, you patch the OS, no managed TLS |
| **Vercel Hobby / Netlify Functions** | serverless function | free TLS and deploys; the scanner can be wrapped as one function | execution time limits (seconds, not minutes) and request-count limits per invocation; a 12-link scan may not fit |
| **Cloudflare Workers** | edge worker | very cheap at scale, global | free plan limits CPU time and subrequests per invocation; `node:http` and raw sockets are not available, so `fetch.js` would need rewriting on the Workers API |
| **Fly.io / Railway** | container | closest to "just runs" | their free allowances were reduced or removed; expect a small monthly bill |

My recommendation for the next step, if he wants it online for free: **Render free web service**, because
the code runs unmodified and the only real cost is a cold start. If he wants it reliable, the Oracle
Always Free VM is the honest free option, at the price of maintaining a server.

Nothing was deployed, no account was created, and no terms were accepted.

## 11. Files

```
wit/
  server.js            http server + one streaming endpoint + rate limit
  lib/ssrf.js          the security gate (address validation, private range blocks, pinning)
  lib/fetch.js         the only code that talks to the internet (timeouts, caps, TLS details)
  lib/parse.js         tolerant HTML reader (no dependencies)
  lib/checks-page.js   performance and technical SEO findings
  lib/checks-net.js    security, links, UX/accessibility, and the "not tested" notes
  lib/score.js         the scoring model, isolated so it can be audited in one read
  lib/scanner.js       one scan, start to finish, with progress stages
  public/index.html    the interface
  public/app.css       design, responsive, print stylesheet
  public/app.js        i18n (EN/AR + RTL), streaming client, report rendering
  test/scan-cli.js     run the engine without the UI
  test/shoot.js        drives the real UI in Chrome, screenshots desktop/phone/print, EN/AR
  test/results/        JSON of every scan run during testing
  test/shots/          screenshots and PDFs from those runs
```
