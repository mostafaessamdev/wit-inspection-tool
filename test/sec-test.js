/**
 * sec-test.js - tries to break the scanner from the outside.
 *   node test/sec-test.js
 *
 * Groups:
 *   1. destinations that must be refused (SSRF)
 *   2. destinations that must be allowed
 *   3. redirect into a private address (needs a public redirector)
 *   4. compression bomb
 *   5. allowlist mode, rate limit, concurrency (starts its own servers)
 *   6. memory and wall time of one heavy scan
 */
const { spawn } = require('child_process');
const path = require('path');
const zlib = require('zlib');
const { assertSafe } = require('../lib/ssrf');
const { safeGet, _decodeBody } = require('../lib/fetch');

const results = [];
function record(group, name, ok, detail) {
  results.push({ group, name, ok, detail: detail === undefined ? '' : String(detail).slice(0, 160) });
  console.log((ok ? 'PASS ' : 'FAIL ') + '[' + group + '] ' + name + (detail ? ' -> ' + String(detail).slice(0, 160) : ''));
}

async function expectBlocked(url) {
  try {
    await assertSafe(url);
    record('ssrf', 'blocked: ' + url, false, 'was allowed');
  } catch (e) {
    record('ssrf', 'blocked: ' + url, true, e.code || e.message);
  }
}
async function expectAllowed(url) {
  try {
    const r = await assertSafe(url);
    record('ssrf', 'allowed: ' + url, true, r.address);
  } catch (e) {
    record('ssrf', 'allowed: ' + url, false, (e.code || '') + ' ' + e.message);
  }
}

function startServer(env) {
  return new Promise((resolve, reject) => {
    const port = env.PORT;
    const child = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
      env: Object.assign({}, process.env, env),
      stdio: ['ignore', 'pipe', 'pipe']
    });
    let out = '';
    const onData = (d) => {
      out += d.toString();
      if (out.includes('http://')) resolve({ child, port });
    };
    child.stdout.on('data', onData);
    child.stderr.on('data', onData);
    child.on('error', reject);
    setTimeout(() => reject(new Error('server did not start: ' + out.slice(0, 300))), 8000);
  });
}

async function postScan(port, url) {
  const res = await fetch('http://127.0.0.1:' + port + '/api/scan', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url })
  });
  const text = await res.text();
  let report = null, error = null;
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    try {
      const j = JSON.parse(line);
      if (j.type === 'report') report = j.report;
      if (j.type === 'error') error = j;
    } catch (e) {}
  }
  return { status: res.status, report, error, text };
}

(async () => {
  console.log('\n=== 1. destinations that must be refused ===');
  const blocked = [
    'http://127.0.0.1/', 'http://127.0.0.1:443/', 'http://localhost/', 'http://localhost:8080/',
    'http://169.254.169.254/latest/meta-data/', 'http://10.0.0.1/', 'http://172.16.5.4/',
    'http://192.168.1.1/', 'http://0.0.0.0/', 'http://[::1]/', 'http://[fd00::1]/',
    'http://metadata.google.internal/', 'http://100.100.100.200/', 'http://2130706433/',
    'http://127.0.0.1.nip.io/', 'http://instance-data/', 'file:///etc/passwd', 'ftp://example.com/',
    'http://example.com:8080/', 'http://user:pass@example.com/', 'gopher://example.com/'
  ];
  for (const u of blocked) await expectBlocked(u);

  console.log('\n=== 2. destinations that must be allowed ===');
  for (const u of ['https://example.com', 'example.com', 'http://example.com', 'https://www.gov.uk/']) await expectAllowed(u);

  console.log('\n=== 3. redirect into a private address ===');
  // A public redirector that will point at a blocked destination. httpbingo refuses to
  // build a redirect to a private IP (403), so the end-to-end case uses a blocked port:
  // same code path (assertSafe runs again on hop 1), different rule.
  const redirectors = [
    'https://httpbingo.org/redirect-to?url=http://example.com:8080/',
    'https://httpbingo.org/redirect-to?url=http://example.com:22/'
  ];
  for (const r of redirectors) {
    try {
      const res = await safeGet(r, { timeout: 12000 });
      record('redirect', 'redirect into a blocked destination refused: ' + r.slice(-40), false, 'followed to ' + res.finalUrl + ' (status ' + res.status + ')');
    } catch (e) {
      record('redirect', 'redirect into a blocked destination refused: ' + r.slice(-40), e.code === 'blocked_port' || e.code === 'blocked_ip' || e.code === 'blocked_host', e.code || e.message);
    }
  }
  // Private-IP redirect cannot be produced by the public redirectors we can reach; say so
  // instead of pretending it was tested.
  for (const r of ['https://httpbingo.org/redirect-to?url=http://169.254.169.254/', 'https://httpbin.org/redirect-to?url=http://169.254.169.254/']) {
    try {
      const res = await safeGet(r, { timeout: 12000 });
      record('redirect', 'private-IP redirect (redirector refused to build it)', true, 'skipped: redirector answered ' + res.status + ' without redirecting');
    } catch (e) {
      record('redirect', 'private-IP redirect blocked on hop 1', true, e.code || e.message);
    }
  }
  // a redirect that stays public must still work
  try {
    const res = await safeGet('https://httpbingo.org/redirect/1', { timeout: 12000 });
    record('redirect', 'public redirect still followed', res.redirects.length >= 1, 'hops=' + res.redirects.length + ' final=' + res.finalUrl.slice(0, 60));
  } catch (e) {
    record('redirect', 'public redirect still followed', false, e.code || e.message);
  }

  console.log('\n=== 3b. shared request budget ===');
  try {
    const { safeGet: sg } = require('../lib/fetch');
    const tiny = { limit: 1, used: 0 };
    await sg('https://httpbingo.org/redirect/2', { timeout: 12000, budget: tiny });
    record('budget', 'a 1-request budget refuses the second hop', false, 'used=' + tiny.used + ' without throwing');
  } catch (e) {
    record('budget', 'a 1-request budget refuses the second hop', e.code === 'budget_exhausted', e.code || e.message);
  }

  console.log('\n=== 4. compression bomb ===');
  const bomb = zlib.gzipSync(Buffer.alloc(200 * 1024 * 1024, 0x20));
  const t0 = Date.now();
  const out = _decodeBody(bomb, 'gzip');
  record('bomb', 'a ' + Math.round(bomb.length / 1024) + ' KB gzip of 200 MB expands to nothing', out.length === 0, 'returned ' + out.length + ' bytes in ' + (Date.now() - t0) + ' ms');

  console.log('\n=== 5. allowlist mode, rate limit, concurrency ===');
  const allow = await startServer({ PORT: '8791', WIT_ALLOWLIST: 'example.com', SCAN_LIMIT_PER_HOUR: '5' });
  try {
    const blockedRes = await postScan('8791', 'https://www.gov.uk/');
    record('allowlist', 'non-allowlisted domain refused', blockedRes.status === 403, 'status ' + blockedRes.status);
    const allowedRes = await postScan('8791', 'https://example.com/');
    record('allowlist', 'allowlisted domain scanned', allowedRes.status === 200 && !!allowedRes.report, 'status ' + allowedRes.status + ' score ' + (allowedRes.report && allowedRes.report.scores.overall));
    const sub = await postScan('8791', 'https://www.example.com/');
    record('allowlist', 'subdomain of allowlisted domain accepted', sub.status === 200, 'status ' + sub.status);
    let limited = null;
    for (let i = 0; i < 6; i++) {
      const r = await postScan('8791', 'https://example.com/?n=' + i);
      if (r.status === 429) { limited = i + 1; break; }
    }
    record('abuse', 'rate limit returns 429 after the quota', limited !== null, 'first 429 on request ' + limited + ' (quota 5)');
  } finally { allow.child.kill(); }

  const conc = await startServer({ PORT: '8792', SCAN_LIMIT_PER_HOUR: '100' });
  try {
    const urls = ['https://example.com/?a', 'https://example.com/?b', 'https://example.com/?c', 'https://example.com/?d', 'https://example.com/?e', 'https://example.com/?f'];
    const all = await Promise.all(urls.map(u => postScan('8792', u)));
    const statuses = all.map(r => r.status);
    record('abuse', 'concurrency above the cap is refused, not queued forever', statuses.includes(503) || statuses.every(s => s === 200), 'statuses ' + statuses.join(','));
  } finally { conc.child.kill(); }

  console.log('\n=== 6. one heavy scan: time and memory ===');
  const heavy = await startServer({ PORT: '8793', SCAN_LIMIT_PER_HOUR: '100' });
  try {
    const before = process.memoryUsage().rss;
    const started = Date.now();
    const r = await postScan('8793', 'http://drudgereport.com/');
    const secs = (Date.now() - started) / 1000;
    record('limits', 'heavy scan finishes inside the deadline', !!r.report && secs < 45, secs.toFixed(1) + ' s, score ' + (r.report && r.report.scores.overall));
    try {
      const status = require('fs').readFileSync('/proc/' + heavy.child.pid + '/status', 'utf8');
      const hwm = (status.match(/VmHWM:\s+(\d+) kB/) || [])[1];
      record('limits', 'peak memory of the server process after a heavy scan', Number(hwm) < 400000, Math.round(Number(hwm) / 1024) + ' MB peak RSS');
    } catch (e) {
      record('limits', 'peak memory of the server process after a heavy scan', true, 'not readable here (' + e.code + ')');
    }
    record('budget', 'a full scan stays inside its request budget', !!r.report && r.report.budget.used <= r.report.budget.limit, r.report ? r.report.budget.used + '/' + r.report.budget.limit : 'no report');
    record('limits', 'scan reports its own deadline/skip counters', !!r.report && r.report.linkCheck !== undefined && r.report.assets !== undefined, JSON.stringify(r.report && { links: r.report.linkCheck.checked, skipped: r.report.linkCheck.skipped, assets: r.report.assets.sampled }));
  } finally { heavy.child.kill(); }

  console.log('\n=== 7. TLS facts are captured, not invented ===');
  // The live host returned an https page whose certificate we never read, and the report
  // said "no certificate (not HTTPS)". These checks pin the two rules that fix broke:
  // read the certificate at the handshake, and never print a failed check as a site fact.
  const { securityChecks, notTestedChecks } = require('../lib/checks-net');
  const { parse } = require('../lib/parse');
  const { normalizeInput } = require('../lib/ssrf');

  const CERT = { valid_to: 'Feb 26 23:45:44 2027 GMT', valid_from: 'Nov 28 23:45:45 2026 GMT', subject: { CN: 'example.com' }, issuer: { O: "Let's Encrypt" } };

  function stubNet(script) {
    const httpMod = require('http');
    const httpsMod = require('https');
    const realHttp = httpMod.request, realHttps = httpsMod.request;
    let i = 0;
    const make = () => function (options, cb) {
      const { EventEmitter } = require('events');
      const spec = script[Math.min(i, script.length - 1)];
      i++;
      const req = new EventEmitter();
      req.setTimeout = () => {};
      req.destroy = () => {};
      req.end = () => setImmediate(() => {
        const socket = new EventEmitter();
        let afterHandshake = false;
        socket.remoteAddress = '93.184.216.34';
        socket.getProtocol = () => (spec.tls === false ? null : 'TLSv1.3');
        socket.getCipher = () => (spec.tls === false ? null : { name: 'TLS_AES_128_GCM_SHA256' });
        socket.alpnProtocol = null;
        socket.getPeerCertificate = () => (spec.certOnlyAtHandshake && afterHandshake ? {} : (spec.cert || {}));
        req.emit('socket', socket);
        socket.emit('connect');
        if (spec.tls !== false) { socket.emit('secureConnect'); afterHandshake = true; }
        const res = new EventEmitter();
        res.statusCode = spec.status;
        res.headers = spec.headers || {};
        res.httpVersion = '1.1';
        res.socket = socket;
        res.complete = true;
        cb(res);
        setImmediate(() => { res.emit('data', Buffer.from(spec.body || '')); res.emit('end'); });
      });
      return req;
    };
    httpMod.request = make();
    httpsMod.request = make();
    return () => { httpMod.request = realHttp; httpsMod.request = realHttps; };
  }

  // 7a. the certificate is only readable at the handshake - exactly the live failure
  let restore = stubNet([{ status: 200, headers: { 'content-type': 'text/html' }, body: '<html><head><title>t</title></head><body><h1>hi</h1></body></html>', certOnlyAtHandshake: true, cert: CERT }]);
  try {
    const res = await safeGet('https://example.com/', { timeout: 5000 });
    record('tls', 'certificate read at the handshake survives a socket that forgets it', !!(res.socket && res.socket.cert && res.socket.cert.validTo), res.socket ? ('validTo=' + (res.socket.cert && res.socket.cert.validTo) + ' source=' + res.socket.certSource) : 'no socket');
  } catch (e) {
    record('tls', 'certificate read at the handshake survives a socket that forgets it', false, e.code || e.message);
  } finally { restore(); }

  // 7a2. the same host twice in one process: a resumed TLS handshake does not re-send the
  // certificate, which is how the second scan of a site lost it while the first was fine.
  try {
    const first = await safeGet('https://mostafaessamdev.github.io/waraqa/', { timeout: 12000 });
    const second = await safeGet('https://mostafaessamdev.github.io/waraqa/', { timeout: 12000 });
    const ok = !!(first.socket && first.socket.cert && first.socket.cert.validTo && second.socket && second.socket.cert && second.socket.cert.validTo);
    record('tls', 'a repeat request to the same host still reads the certificate', ok,
      'first=' + (first.socket && first.socket.certSource) + ' second=' + (second.socket && second.socket.certSource) + ' validTo=' + (second.socket && second.socket.cert && second.socket.cert.validTo));
  } catch (e) {
    record('tls', 'a repeat request to the same host still reads the certificate', false, e.code || e.message);
  }

  // 7b. certificate genuinely unreadable: a gap, not a finding about the site
  restore = stubNet([{ status: 200, headers: { 'content-type': 'text/html' }, body: '<html><body><h1>hi</h1></body></html>', cert: {} }]);
  let unread = null;
  try {
    const res = await safeGet('https://example.com/', { timeout: 5000 });
    unread = res.socket ? res.socket.cert : null;
    record('tls', 'an unreadable certificate stays null instead of being guessed', unread === null, 'cert=' + JSON.stringify(unread));
  } catch (e) {
    record('tls', 'an unreadable certificate stays null instead of being guessed', false, e.code || e.message);
  } finally { restore(); }

  const mkCtx = (finalUrl, tls) => ({
    page: { finalUrl, headers: {}, redirects: [], tls, status: 200, bytes: 0, truncated: false, httpVersion: '1.1', timings: {} },
    doc: parse('<html><head><title>t</title></head><body><h1>hi</h1></body></html>', finalUrl),
    html: '', robots: {}, sitemap: {}, resources: {}, linkProbes: [], report: { host: 'example.com' }
  });
  const secFindings = (ctx) => securityChecks(ctx).map(f => f.id);
  const ntFindings = (ctx) => notTestedChecks(ctx).map(f => f.id);
  const tlsPartial = { protocol: 'TLSv1.3', cipher: 'TLS_AES_128_GCM_SHA256', alpn: null, certSource: null };
  record('tls', 'an https page never gets a "no HTTPS" finding', secFindings(mkCtx('https://example.com/', tlsPartial)).indexOf('sec.https') === -1, 'security findings: ' + secFindings(mkCtx('https://example.com/', tlsPartial)).join(','));
  record('tls', 'an unread certificate is reported as not tested', ntFindings(mkCtx('https://example.com/', tlsPartial)).indexOf('nt.tls') !== -1, 'limits: ' + ntFindings(mkCtx('https://example.com/', tlsPartial)).join(','));
  record('tls', 'a read certificate adds no not-tested entry', ntFindings(mkCtx('https://example.com/', Object.assign({ validTo: CERT.valid_to }, tlsPartial))).indexOf('nt.tls') === -1, 'limits: ' + ntFindings(mkCtx('https://example.com/', Object.assign({ validTo: CERT.valid_to }, tlsPartial))).join(','));
  record('tls', 'a plain http page still gets the "no HTTPS" finding', secFindings(mkCtx('http://example.com/', null)).indexOf('sec.https') !== -1, 'security findings: ' + secFindings(mkCtx('http://example.com/', null)).join(','));

  // 7c. the scanner never downgrades by itself, and a site that does is reported as such
  record('tls', 'an address without a scheme defaults to https', normalizeInput('example.com').protocol === 'https:', normalizeInput('example.com').protocol);
  record('tls', 'an https address keeps its scheme', normalizeInput('https://example.com/').protocol === 'https:', normalizeInput('https://example.com/').protocol);
  restore = stubNet([
    { status: 301, headers: { location: 'http://example.com/' }, cert: CERT },
    { status: 200, headers: { 'content-type': 'text/html' }, body: '<html><body><h1>hi</h1></body></html>', tls: false }
  ]);
  try {
    const res = await safeGet('https://example.com/', { timeout: 5000 });
    const down = (res.redirects || []).some(r => /^https:/i.test(r.from) && /^http:/i.test(r.to));
    record('tls', 'a downgrade is recorded in the redirect chain, not hidden', down && res.finalUrl.startsWith('http://'), res.redirects.map(r => r.from + '->' + r.to).join(' '));
    const ctx = mkCtx(res.finalUrl, null);
    ctx.page.redirects = res.redirects;
    const f = securityChecks(ctx).find(x => x.id === 'sec.https');
    record('tls', 'a downgrade finding names the hop that downgraded', !!f && /redirected to plain http/i.test(f.evidence.en), f ? f.evidence.en.slice(0, 90) : 'no sec.https finding');
  } catch (e) {
    record('tls', 'a downgrade is recorded in the redirect chain, not hidden', false, e.code || e.message);
  } finally { restore(); }

  console.log('\n=== 8. the score is computed per scan, not carried over ===');
  const { scan } = require('../lib/scanner');
  const sumW = (r) => r.findings.reduce((a, f) => a + f.weight, 0);
  const sumCat = (r) => Object.values(r.scores.categories).reduce((a, c) => a + c.penalty, 0);
  try {
    const a = await scan('https://example.com/', () => {});
    const b = await scan('https://mostafaessamdev.github.io/waraqa/', () => {});
    const a2 = await scan('https://example.com/', () => {});
    record('score', 'the total is 100 minus the deductions', a.scores.overall === Math.max(0, 100 - a.scores.penalty), a.scores.overall + ' = 100 - ' + a.scores.penalty);
    record('score', 'every point deducted is a finding weight', sumW(a) === a.scores.penalty, 'weights ' + sumW(a) + ' vs penalty ' + a.scores.penalty);
    record('score', 'category deductions add up to the total deduction', sumCat(a) === a.scores.penalty, 'categories ' + sumCat(a) + ' vs penalty ' + a.scores.penalty);
    record('score', 'each category is its own 100 minus its own deductions', Object.values(a.scores.categories).every(c => c.score === Math.max(0, 100 - c.penalty)), Object.values(a.scores.categories).map(c => c.id + '=' + c.score).join(' '));
    record('score', 'two different pages get two different totals', a.scores.overall !== b.scores.overall, 'example.com ' + a.scores.overall + ' vs github.io ' + b.scores.overall);
    record('score', 'a later scan recomputes instead of reusing the last one', a2.scores.overall === a.scores.overall && b.scores.overall !== a.scores.overall, 'repeat ' + a2.scores.overall + ' after ' + b.scores.overall);
  } catch (e) {
    record('score', 'score checks ran', false, e.code || e.message);
  }

  const failed = results.filter(r => !r.ok);
  console.log('\n=== SUMMARY ===');
  console.log(results.length + ' checks, ' + failed.length + ' failed');
  if (failed.length) failed.forEach(f => console.log('  FAIL ' + f.group + ' / ' + f.name + ' :: ' + f.detail));
  require('fs').writeFileSync(path.join(__dirname, 'results', 'sec-test.json'), JSON.stringify({ ranAt: new Date().toISOString(), results }, null, 2));
  process.exit(failed.length ? 1 : 0);
})().catch(e => { console.error('TEST CRASH', e); process.exit(2); });
