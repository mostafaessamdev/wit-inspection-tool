'use strict';
/**
 * server.js - the whole backend. No dependencies: node >= 18, `node server.js`.
 *
 *   GET  /                 the app
 *   POST /api/scan         { "url": "example.com" } -> newline-delimited JSON:
 *                          {"type":"progress", stage, pct, message:{en,ar}}
 *                          {"type":"report", report}
 *                          {"type":"error", code, message, detail}
 *   GET  /api/health       { ok, version, uptime }
 *
 * Why a server at all: a browser page cannot read another site's headers, timing,
 * TLS certificate or link status - CORS blocks all of it. The scan therefore runs
 * here and the browser only renders what this process actually measured.
 */
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { scan } = require('./lib/scanner');
const { ScanError, normalizeInput } = require('./lib/ssrf');

const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || '127.0.0.1';
const VERSION = '0.1.1';
const PUBLIC_DIR = path.join(__dirname, 'public');

const RATE = { windowMs: 60 * 60 * 1000, max: Number(process.env.SCAN_LIMIT_PER_HOUR || 30) };
const buckets = new Map();
const MAX_CONCURRENT = 3;
let active = 0;

/**
 * Private preview mode. Set WIT_ALLOWLIST to a comma-separated list of domains and the
 * scanner will only fetch those (subdomains included). Empty means "no allowlist".
 * This is what makes a demo instance safe to hand to one person before the public gate.
 */
const ALLOWLIST = String(process.env.WIT_ALLOWLIST || '')
  .split(',')
  .map(x => x.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/\.$/, ''))
  .filter(Boolean);

function isAllowlisted(hostname) {
  if (!ALLOWLIST.length) return true;
  const h = String(hostname || '').toLowerCase().replace(/^www\./, '').replace(/\.$/, '');
  return ALLOWLIST.some(a => h === a.replace(/^www\./, '') || h.endsWith('.' + a.replace(/^www\./, '')));
}

/** Logs never keep the scanned URL: only a short hash of the hostname. */
function hostTag(u) {
  try {
    const host = new URL(u).hostname.toLowerCase();
    return crypto.createHash('sha1').update(host).digest('hex').slice(0, 10);
  } catch (e) {
    return 'unparseable';
  }
}

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2'
};

function rateOk(ip) {
  const now = Date.now();
  const b = buckets.get(ip) || { start: now, count: 0 };
  if (now - b.start > RATE.windowMs) { b.start = now; b.count = 0; }
  b.count++;
  buckets.set(ip, b);
  return { ok: b.count <= RATE.max, remaining: Math.max(0, RATE.max - b.count), resetInMs: RATE.windowMs - (now - b.start) };
}

function baseHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'geolocation=(), camera=(), microphone=()');
  res.setHeader('Content-Security-Policy', "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'self'");
}

function sendJson(res, status, obj) {
  baseHeaders(res);
  const body = JSON.stringify(obj);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(body);
}

function serveStatic(req, res, urlPath) {
  const rel = urlPath === '/' ? 'index.html' : urlPath.replace(/^\/+/, '');
  const file = path.join(PUBLIC_DIR, path.normalize(rel).replace(/^(\.\.[/\\])+/, ''));
  if (!file.startsWith(PUBLIC_DIR)) { sendJson(res, 403, { error: 'forbidden' }); return; }
  fs.readFile(file, (err, data) => {
    if (err) { sendJson(res, 404, { error: 'not_found', path: rel }); return; }
    baseHeaders(res);
    res.writeHead(200, {
      'Content-Type': MIME[path.extname(file)] || 'application/octet-stream',
      'Cache-Control': file.endsWith('.html') ? 'no-store' : 'public, max-age=300'
    });
    res.end(data);
  });
}

async function handleScan(req, res) {
  const ip = (req.socket.remoteAddress || 'unknown').replace(/^::ffff:/, '');
  const rl = rateOk(ip);
  if (!rl.ok) {
    sendJson(res, 429, { error: 'rate_limited', message: 'Too many scans from this address. Try again later.', resetInMs: rl.resetInMs });
    return;
  }
  if (active >= MAX_CONCURRENT) {
    sendJson(res, 503, { error: 'busy', message: 'The scanner is busy with other scans. Try again in a moment.' });
    return;
  }

  let raw = '';
  let tooBig = false;
  req.on('data', (c) => { raw += c; if (raw.length > 4096) { tooBig = true; req.destroy(); } });
  req.on('end', async () => {
    if (tooBig) { sendJson(res, 413, { error: 'body_too_large' }); return; }
    let payload;
    try { payload = JSON.parse(raw || '{}'); } catch (e) { sendJson(res, 400, { error: 'bad_json' }); return; }
    const url = payload.url;
    if (!url || typeof url !== 'string') { sendJson(res, 400, { error: 'missing_url', message: 'A url field is required.' }); return; }

    if (ALLOWLIST.length) {
      let host = null;
      try { host = normalizeInput(url).hostname; } catch (e) { host = null; }
      if (!host || !isAllowlisted(host)) {
        sendJson(res, 403, {
          error: 'not_allowlisted',
          message: 'This is a private preview. Only these sites can be scanned: ' + ALLOWLIST.join(', ') + '.',
          allowlist: ALLOWLIST
        });
        return;
      }
    }

    baseHeaders(res);
    res.writeHead(200, {
      'Content-Type': 'application/x-ndjson; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Accel-Buffering': 'no',
      'Connection': 'keep-alive'
    });
    const write = (obj) => { try { res.write(JSON.stringify(obj) + '\n'); } catch (e) {} };

    active++;
    const started = Date.now();
    try {
      const report = await scan(url, { onProgress: (p) => write(Object.assign({ type: 'progress' }, p)) });
      write({ type: 'report', report });
      console.log('[scan] host:' + hostTag(report.finalUrl) + ' status=' + report.status + ' score=' + report.scores.overall +
        ' findings=' + report.findings.length + ' requests=' + report.budget.used + '/' + report.budget.limit +
        ' in ' + (Date.now() - started) + 'ms');
    } catch (e) {
      const known = e instanceof ScanError;
      write({
        type: 'error',
        code: known ? e.code : 'scan_failed',
        message: known ? e.message : 'The scan could not be completed.',
        detail: known ? e.detail : null,
        hint: known ? null : 'The site may have refused the connection, timed out, or returned something that is not HTML.'
      });
      console.log('[scan] FAILED host:' + hostTag(url) + ' -> ' + (e.code || '') + ' ' + e.message);
    } finally {
      active--;
      try { res.end(); } catch (e) {}
    }
  });
}

const server = http.createServer((req, res) => {
  const urlPath = (req.url || '/').split('?')[0];
  if (req.method === 'POST' && urlPath === '/api/scan') return handleScan(req, res);
  if (req.method === 'GET' && urlPath === '/api/health') {
    return sendJson(res, 200, { ok: true, version: VERSION, uptime: Math.round(process.uptime()), active, limitPerHour: RATE.max, allowlist: ALLOWLIST });
  }
  if (req.method === 'GET' || req.method === 'HEAD') return serveStatic(req, res, urlPath);
  return sendJson(res, 405, { error: 'method_not_allowed' });
});

server.headersTimeout = 20000;
server.requestTimeout = 90000;
server.listen(PORT, HOST, () => {
  console.log('Website Inspection Tool v' + VERSION);
  console.log('http://' + HOST + ':' + PORT + '  (scan limit ' + RATE.max + '/hour per address)');
  if (ALLOWLIST.length) console.log('PRIVATE PREVIEW: only these domains can be scanned -> ' + ALLOWLIST.join(', '));
  else console.log('No allowlist set: any public http(s) address can be scanned.');
});
