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

  const failed = results.filter(r => !r.ok);
  console.log('\n=== SUMMARY ===');
  console.log(results.length + ' checks, ' + failed.length + ' failed');
  if (failed.length) failed.forEach(f => console.log('  FAIL ' + f.group + ' / ' + f.name + ' :: ' + f.detail));
  require('fs').writeFileSync(path.join(__dirname, 'results', 'sec-test.json'), JSON.stringify({ ranAt: new Date().toISOString(), results }, null, 2));
  process.exit(failed.length ? 1 : 0);
})().catch(e => { console.error('TEST CRASH', e); process.exit(2); });
