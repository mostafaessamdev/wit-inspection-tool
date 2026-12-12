'use strict';
/**
 * fetch.js - the only place that talks to the internet.
 *
 * - DNS is resolved and validated by ssrf.js first, then the connection is pinned
 *   to that exact IP (so a second DNS answer cannot redirect us into a private network).
 * - Redirects are followed by hand, up to MAX_REDIRECTS, and every hop is re-validated.
 * - Bodies are capped, timeouts are hard, and every phase is timed so the report can
 *   show what was actually measured rather than an estimate.
 */
const http = require('http');
const https = require('https');
const zlib = require('zlib');
const { assertSafe, ScanError } = require('./ssrf');

const UA = 'WebsiteInspectionTool/1.0 (+automated single-page check; respects robots.txt for link sampling)';
// TLS session caching is off on purpose. A resumed handshake does not re-send the peer
// certificate, so `getPeerCertificate()` comes back empty on the second connection to a host
// the process has already talked to. That is what made an https page report "no certificate"
// on the second scan of the same site while the first scan of it was fine. A full handshake
// per request costs a few milliseconds and keeps every scan's evidence independent.
const MAX_REDIRECTS = 5;
// One agent for every scan request: no keep-alive, no TLS session reuse (see the note above).
let scanAgent = null;
const DEFAULT_TIMEOUT = 12000;
const MAX_BYTES = 3 * 1024 * 1024;
// A 3 MB gzip body can expand to gigabytes (a compression bomb). Every decompressor is
// capped, and a body that expands past the cap is dropped instead of held in memory.
const MAX_DECODED_BYTES = 8 * 1024 * 1024;

function decodeBody(buf, encoding) {
  const enc = String(encoding || '').toLowerCase();
  if (!enc) return buf;
  try {
    const opts = { maxOutputLength: MAX_DECODED_BYTES };
    if (enc.includes('br')) return zlib.brotliDecompressSync(buf, opts);
    if (enc.includes('gzip')) return zlib.gunzipSync(buf, opts);
    if (enc.includes('deflate')) return zlib.inflateSync(buf, opts);
  } catch (e) {
    // ERR_BUFFER_TOO_LARGE / Z_BUF_ERROR: refuse the bomb, keep the scan alive with an empty body.
    return Buffer.alloc(0);
  }
  return buf;
}

/**
 * Everything the report says about the connection's TLS. Returns nulls, never throws:
 * a fact we could not read stays null and the report says "not read" instead of
 * turning the gap into a claim about the site.
 */
function readTls(socket) {
  const out = { protocol: null, cipher: null, alpn: null, cert: null };
  if (!socket) return out;
  try { out.protocol = socket.getProtocol ? (socket.getProtocol() || null) : null; } catch (e) {}
  try { out.cipher = socket.getCipher ? ((socket.getCipher() || {}).name || null) : null; } catch (e) {}
  try { out.alpn = socket.alpnProtocol || null; } catch (e) {}
  try {
    if (!socket.getPeerCertificate) return out;
    const c = socket.getPeerCertificate();
    if (!c || !c.valid_to) return out;
    out.cert = {
      subject: c.subject, issuer: c.issuer,
      validFrom: c.valid_from, validTo: c.valid_to,
      bits: c.bits || null, san: c.subjectaltname || null
    };
  } catch (e) {}
  return out;
}

function once(url, opts) {
  return new Promise((resolveOuter, rejectOuter) => {
    let settled = false;
    let hardTimer = null;
    const settle = (fn, value) => {
      if (settled) return;
      settled = true;
      if (hardTimer) clearTimeout(hardTimer);
      fn(value);
    };
    const resolve = (v) => settle(resolveOuter, v);
    const reject = (e) => settle(rejectOuter, e);
    const started = process.hrtime.bigint();
    const isHttps = url.protocol === 'https:';
    const lib = isHttps ? https : http;
    if (isHttps && !scanAgent) scanAgent = new https.Agent({ keepAlive: false, maxCachedSessions: 0 });
    const timeout = opts.timeout || DEFAULT_TIMEOUT;
    const maxBytes = opts.maxBytes || MAX_BYTES;
    const t = { start: 0, connect: null, tls: null, firstByte: null, end: null };
    // TLS facts are read the moment the handshake completes. Reading them later, off the
    // response socket, is not reliable: some servers close the connection right after the
    // body, and a closed TLS socket no longer hands back its peer certificate. That is how
    // an https page once came back as "no certificate" - a check that failed was printed
    // as a fact about the site. Capture first, fall back second, and say which one it was.
    const tlsFacts = { protocol: null, cipher: null, alpn: null, cert: null, source: null };

    const req = lib.request({
      protocol: url.protocol,
      hostname: url.hostname,
      port: url.port || (isHttps ? 443 : 80),
      path: url.pathname + url.search,
      method: opts.method || 'GET',
      servername: isHttps ? url.hostname.replace(/^\[|\]$/g, '') : undefined,
      // Pin the connection to the address ssrf.js approved.
      // Node 20+ asks for all addresses (autoSelectFamily); answer in the shape it asked for.
      lookup: (hostname, options, cb) => {
        const family = opts.family || 4;
        if (options && options.all) return cb(null, [{ address: opts.address, family }]);
        return cb(null, opts.address, family);
      },
      autoSelectFamily: false,
      headers: Object.assign({
        'user-agent': UA,
        'accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'accept-encoding': 'gzip, deflate, br',
        'accept-language': 'en-US,en;q=0.9,ar;q=0.8',
        'connection': 'close'
      }, opts.headers || {}),
      rejectUnauthorized: opts.rejectUnauthorized !== false,
      agent: isHttps ? scanAgent : undefined
    }, (res) => {
      t.firstByte = Number(process.hrtime.bigint() - started) / 1e6;
      const chunks = [];
      let size = 0;
      let truncated = false;
      res.on('data', (c) => {
        size += c.length;
        if (size > maxBytes) { truncated = true; res.destroy(); return; }
        chunks.push(c);
      });
      res.on('end', () => {
        t.end = Number(process.hrtime.bigint() - started) / 1e6;
        resolve({
          status: res.statusCode,
          headers: res.headers,
          raw: Buffer.concat(chunks),
          truncated,
          bytes: size,
          httpVersion: res.httpVersion,
          timings: t,
          socket: res.socket ? (function () {
            const late = readTls(res.socket);
            return {
              remoteAddress: res.socket.remoteAddress,
              protocol: tlsFacts.protocol || late.protocol || null,
              cipher: tlsFacts.cipher || late.cipher || null,
              alpn: tlsFacts.alpn || late.alpn || null,
              cert: tlsFacts.cert || late.cert || null,
              certSource: tlsFacts.cert ? tlsFacts.source : (late.cert ? 'response' : null)
            };
          })() : null
        });
      });
      res.on('error', reject);
      res.on('aborted', () => reject(Object.assign(new Error('response aborted'), { code: 'EABORTED' })));
      res.on('close', () => {
        if (!res.complete) reject(Object.assign(new Error('connection closed before the response finished'), { code: 'ECONNRESET' }));
      });
    });

    req.setTimeout(timeout, () => {
      req.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' }));
    });
    // Hard ceiling: a socket that closes without 'end' and without 'error' must not
    // leave the scan waiting forever. This is the belt to setTimeout's braces.
    hardTimer = setTimeout(() => {
      try { req.destroy(); } catch (e) {}
      reject(Object.assign(new Error('request timed out'), { code: 'ETIMEDOUT' }));
    }, timeout + 2500);
    req.on('socket', (socket) => {
      socket.once('connect', () => { t.connect = Number(process.hrtime.bigint() - started) / 1e6; });
      socket.once('secureConnect', () => {
        t.tls = Number(process.hrtime.bigint() - started) / 1e6;
        if (!isHttps) return;
        const facts = readTls(socket);
        tlsFacts.protocol = facts.protocol;
        tlsFacts.cipher = facts.cipher;
        tlsFacts.alpn = facts.alpn;
        if (facts.cert) { tlsFacts.cert = facts.cert; tlsFacts.source = 'handshake'; }
      });
    });
    req.on('error', reject);
    req.end(opts.body || undefined);
  });
}

/**
 * Safe single request with manual redirect handling.
 * Returns { finalUrl, status, headers, body(Buffer), text, bytes, httpVersion, timings, redirects[], socket }
 */
async function safeGet(rawUrl, opts) {
  opts = opts || {};
  // opts.budget is one shared counter for the whole scan: { limit, used }. Every request
  // below - main page, each redirect hop, robots, sitemap, assets, link probes - spends one.
  const budget = opts.budget || null;
  let current = rawUrl;
  const redirects = [];
  const maxHops = typeof opts.maxRedirects === 'number' ? Math.min(opts.maxRedirects, MAX_REDIRECTS) : MAX_REDIRECTS;
  const total = { dns: 0, connect: 0, tls: 0, ttfb: 0, wall: 0 };
  const wallStart = Date.now();

  for (let hop = 0; hop <= maxHops; hop++) {
    if (budget) {
      if (budget.used >= budget.limit) {
        throw new ScanError('budget_exhausted', 'This scan reached its request budget (' + budget.limit + ' requests) before finishing.');
      }
      budget.used++;
    }
    const check = await assertSafe(current, opts.allowedPorts);
    const dnsStart = Date.now();
    // assertSafe already resolved; the pin below makes the second lookup irrelevant.
    const res = await once(check.url, { method: opts.method || 'GET', timeout: opts.timeout, maxBytes: opts.maxBytes, address: check.address, family: check.family, headers: opts.headers, body: opts.body });
    total.dns += 0;
    total.connect += res.timings.connect || 0;
    total.tls += res.timings.tls || 0;
    total.ttfb += res.timings.firstByte || 0;

    const location = res.headers.location;
    if (res.status >= 300 && res.status < 400 && location) {
      let next;
      try { next = new URL(location, check.url).href; } catch (e) { throw new ScanError('bad_redirect', 'The site redirected to an address that cannot be read.'); }
      redirects.push({ from: check.url.href, to: next, status: res.status });
      current = next;
      continue;
    }
    total.wall = Date.now() - wallStart;
    const body = decodeBody(res.raw, res.headers['content-encoding']);
    return {
      finalUrl: check.url.href,
      status: res.status,
      headers: res.headers,
      body,
      text: body.toString('utf8'),
      bytes: body.length,
      wireBytes: res.bytes,
      truncated: res.truncated,
      httpVersion: res.httpVersion,
      timings: { ttfbMs: Math.round(total.ttfb), connectMs: Math.round(total.connect), tlsMs: Math.round(total.tls), wallMs: total.wall },
      redirects,
      socket: res.socket
    };
  }
  throw new ScanError('too_many_redirects', 'The site redirects more than ' + maxHops + ' times.');
}

/** Small HEAD/GET used for link checking. Never throws: returns a status object. */
async function probe(url, opts) {
  opts = opts || {};
  try {
    const res = await safeGet(url, { method: 'GET', timeout: opts.timeout || 8000, maxBytes: 64 * 1024, maxRedirects: 2, allowedPorts: opts.allowedPorts, budget: opts.budget });
    return { url, status: res.status, ok: res.status >= 200 && res.status < 400, redirects: res.redirects.length, error: null };
  } catch (e) {
    return { url, status: 0, ok: false, redirects: 0, error: e.code || 'error', message: e.message };
  }
}

module.exports = { safeGet, probe, UA, MAX_REDIRECTS, _decodeBody: decodeBody, MAX_DECODED_BYTES };
