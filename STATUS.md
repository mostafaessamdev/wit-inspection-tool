# STATUS - Website Inspection Tool v0.1.0 (12 Dec 2026)

## Works right now
- `node server.js` -> `http://127.0.0.1:8787`, no dependencies, Node 18+.
- Real scan of any public URL: page fetch, timing, headers, TLS certificate, robots.txt, sitemap,
  8 sampled assets, up to 12 link probes, then 40+ checks across 5 categories.
- Findings in English and Arabic, each with evidence, impact, plain explanation, fix and a basis label
  (measured / inferred / not tested).
- Transparent score: 100 minus deductions (critical 10, high 6, medium 3, low 1, notes 0). Printed in the UI.
- Print/PDF: dedicated A4 print stylesheet with a cover (your name, client name, URL, date, score).
- Tested end to end in Chrome at 1440 px and 390 px, EN + AR (RTL), on 5 real sites:
  gov.uk 94, lapetiteboulange.com 75, bbc.com/news 69, example.com 60, drudgereport.com 27.

## Half-built / weak
1. **Link failures are ambiguous.** A request that times out or is refused is reported as "did not answer
   our request", separated from real 4xx/5xx, but from this sandbox many external hosts are unreachable,
   so those counts can be inflated. Verify by opening the URL yourself before telling a client.
2. **Mobile checks are markup checks.** Viewport rules and inline font sizes are read from HTML. Nothing
   is rendered, so real layout, tap targets and contrast are untested.
3. **No crawl.** One page plus a link sample. A site-wide report needs a queue and a URL store.
4. **Arabic is hand-written, not reviewed by a native editor.** It is careful MSA, but a native review
   before selling is worth doing.
5. **Print cover is the only white-label step.** No logo upload, no colour control, no saved templates.

## Not started
Accounts, saved scan history, shareable report links, team seats, PDF generated server-side, headless
browser for rendered checks, full crawl, scheduling/re-scan, payments.

## Security / release check (12 Dec 06:43)
`node test/sec-test.js` -> 39 checks, 0 failed. Blocked: loopback, private, link-local, CGNAT,
cloud metadata (169.254.169.254, 100.100.100.200), IPv6 ULA/link-local, IPv4-mapped IPv6, decimal-IP
forms, internal hostnames, non-http schemes, credentials in URL, non-80/443 ports. DNS answers are
validated and the socket is pinned to the checked address. Redirects are re-validated on every hop.
Compression bombs are capped at 8 MB. One scan has a 40 s ceiling; 3 concurrent scans; 30/hour per IP;
68 MB peak RSS after the heaviest scan.
Since that review: a shared request budget across hops (SCAN_MAX_REQUESTS, 40 default; a 1-request
budget refuses the second hop, a heavy scan uses 22/40), logs keep only a 10-character host hash, never
the URL, and TLS facts are captured at the handshake so a closed socket can no longer turn an unread
certificate into a "no certificate" finding. 51 checks pass.

## Fixed 12 Dec 11:45 - the false "no certificate"
The live deploy reported an https GitHub Pages site as "no certificate (not HTTPS)" with "protocol 1.1".
Two causes, both now closed:
1. The certificate was read off the response socket after the body arrived, and on that host the socket
   had already closed, so `getPeerCertificate()` returned nothing.
2. The real reason it kept happening: TLS session reuse. A resumed handshake does not re-send the peer
   certificate, so every connection after the first to the same host came back with no certificate at
   all. The first scan of a site was fine, every later one in the same process was not - which is why
   gov.uk looked healthy while github.io, scanned earlier in that process, did not.
"Protocol 1.1" was the HTTP version under a label that said only "Protocol", which reads like TLS 1.1.
Now: TLS sessions are not reused (`maxCachedSessions: 0`), protocol, cipher and certificate are captured
on `secureConnect`, a certificate that still cannot be read is reported as "certificate not read on this
scan" under what the scan could not check - never as a fact about the site - the header says "HTTP
version" and "TLS" separately, an https address that redirects down to http is a critical finding that
names the hop, and the score prints its own arithmetic (100 minus the deductions equals the total).

## Checked 12 Dec 11:45 - is the score computed per scan?
Yes. example.com over http 53, github.io 84, gov.uk 94, lapetiteboulange.com 69, drudgereport.com 27.
On every one: total = 100 - deductions, deductions = sum of finding weights = sum of category
deductions, and each category is its own 100 minus its own deductions (category scores are not averaged
into the total, and the report says so). A repeat scan recomputes the same total; a scan interleaved
between two others does not inherit either number. 6 checks cover it (58 total, 0 failed).

## Next three things
1. **Headless render pass** (Playwright/Chromium) behind a flag: real LCP, CLS, contrast, tap targets.
   That is the biggest honesty upgrade available, and it is what makes the report match what a visitor sees.
2. **Saved reports + share link** (SQLite or Postgres): a freelancer needs to send a URL, not a file,
   and needs the before/after pair a month later.
3. **White-label package**: logo, colour, contact block on the PDF cover, and a template for the
   "what we recommend next" section, so a report goes out without editing.

## Known bugs / notes
- The 30 scans/hour limit is in-memory per IP; a restart clears it and a proxy hides real IPs.
- `bytes` for assets is the decoded body size; a gzip'd asset shows its uncompressed size.
- The score is not comparable with Lighthouse or PageSpeed, and the UI says so in both languages.
