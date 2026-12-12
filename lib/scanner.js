'use strict';
/**
 * scanner.js - one scan, start to finish.
 *
 * Order matters and is visible to the user: validate -> fetch -> parse -> robots ->
 * sample assets -> probe links -> checks -> score. Every stage reports progress, and
 * every stage can fail on its own without taking the report down with it.
 */
const crypto = require('crypto');
const { assertSafe, ScanError } = require('./ssrf');
const { safeGet, probe } = require('./fetch');
const { parse } = require('./parse');
const { performanceChecks, seoChecks } = require('./checks-page');
const { securityChecks, linkChecks, uxChecks, notTestedChecks } = require('./checks-net');
const { score, CATEGORIES } = require('./score');

const MAX_ASSETS = 8;
const MAX_INTERNAL_LINKS = 8;
const MAX_EXTERNAL_LINKS = 4;
// A scan must always end. This ceiling bounds the whole run, not one request.
const SCAN_DEADLINE_MS = Number(process.env.SCAN_DEADLINE_MS || 40000);
// One request budget for the whole scan, redirect hops included, so a hostile page cannot
// turn 12 link probes into 36 requests by redirecting each one twice.
const MAX_REQUESTS_PER_SCAN = Number(process.env.SCAN_MAX_REQUESTS || 40);
const dbg = (...a) => { if (process.env.WIT_DEBUG) console.error('[dbg]', ...a); };

function sameHost(a, b) {
  try { return new URL(a).hostname.replace(/^www\./, '') === new URL(b).hostname.replace(/^www\./, ''); } catch (e) { return false; }
}

async function pool(items, limit, worker, deadline) {
  const out = new Array(items.length);
  let i = 0;
  let skipped = 0;
  const runners = new Array(Math.min(limit, items.length)).fill(0).map(async () => {
    while (i < items.length) {
      if (deadline && Date.now() > deadline) {
        // Out of time: stop starting new work instead of holding the slot open.
        while (i < items.length) { out[i++] = { skipped: true }; skipped++; }
        break;
      }
      const idx = i++;
      try { out[idx] = await worker(items[idx], idx); }
      catch (e) { out[idx] = { error: e.code || 'error', message: e.message }; }
    }
  });
  await Promise.all(runners);
  out.skipped = skipped;
  return out;
}

async function sampleAssets(doc, baseUrl, deadline, budget) {
  const seen = new Set();
  const candidates = [];
  const add = (url, type) => {
    if (!url || seen.has(url)) return;
    if (!/^https?:\/\//i.test(url)) return;
    seen.add(url);
    candidates.push({ url, type });
  };
  doc.styles.forEach(s => add(s.href, 'css'));
  doc.scripts.forEach(s => add(s.src, 'js'));
  doc.images.forEach(i => add(i.src, 'img'));
  // same-origin first: those are the ones the site owner controls
  candidates.sort((a, b) => (sameHost(b.url, baseUrl) ? 1 : 0) - (sameHost(a.url, baseUrl) ? 1 : 0));
  const picked = candidates.slice(0, MAX_ASSETS);
  const results = await pool(picked, 3, async (item) => {
    const res = await safeGet(item.url, { method: 'GET', timeout: 9000, maxBytes: 600 * 1024, budget });
    return {
      url: item.url, type: item.type, status: res.status, bytes: res.bytes,
      contentType: res.headers['content-type'] || null,
      cacheControl: res.headers['cache-control'] || null,
      encoding: res.headers['content-encoding'] || null
    };
  }, deadline);
  const ok = results.filter(r => r && !r.error && !r.skipped);
  return {
    sampled: ok.length,
    skipped: results.skipped || 0,
    failed: results.length - ok.length - (results.skipped || 0),
    bytes: ok.reduce((a, r) => a + (r.bytes || 0), 0),
    slowest: ok.slice().sort((a, b) => b.bytes - a.bytes).slice(0, 3),
    items: ok
  };
}

async function checkRobots(origin, budget) {
  try {
    const res = await safeGet(origin + '/robots.txt', { method: 'GET', timeout: 8000, maxBytes: 64 * 1024, budget });
    const text = res.text || '';
    const lines = text.split(/\r?\n/);
    let disallowAll = false, inStar = false;
    const sitemaps = [];
    lines.forEach(line => {
      const ua = line.match(/^\s*user-agent\s*:\s*(.+)$/i);
      if (ua) { inStar = ua[1].trim() === '*'; return; }
      if (inStar && /^\s*disallow\s*:\s*\/\s*$/i.test(line)) disallowAll = true;
      const sm = line.match(/^\s*sitemap\s*:\s*(\S+)/i);
      if (sm) sitemaps.push(sm[1]);
    });
    return { url: origin + '/robots.txt', status: res.status, ok: res.status === 200, disallowAll, sitemaps, text: text.slice(0, 800) };
  } catch (e) {
    return { url: origin + '/robots.txt', status: 0, ok: false, error: e.code || 'error', disallowAll: false, sitemaps: [] };
  }
}

async function checkSitemap(origin, robots, budget) {
  const url = (robots && robots.sitemaps && robots.sitemaps[0]) || (origin + '/sitemap.xml');
  try {
    const res = await safeGet(url, { method: 'GET', timeout: 8000, maxBytes: 256 * 1024, budget });
    return { url, status: res.status, ok: res.status === 200 && /<urlset|<sitemapindex/i.test(res.text || ''), error: null };
  } catch (e) {
    return { url, status: 0, ok: false, error: e.code || 'error' };
  }
}

async function probeLinks(doc, baseUrl, robots, deadline, budget) {
  const seen = new Set();
  const internal = [], external = [];
  doc.anchors.forEach(a => {
    if (!a.abs || !/^https?:\/\//i.test(a.abs)) return;
    if (seen.has(a.abs)) return;
    if (a.abs.replace(/#.*$/, '') === baseUrl.replace(/#.*$/, '')) return;
    seen.add(a.abs);
    if (sameHost(a.abs, baseUrl)) internal.push(a.abs); else external.push(a.abs);
  });
  // Politeness: if robots.txt forbids crawling, do not walk the site's own links.
  const skipInternal = !!(robots && robots.disallowAll);
  const picked = (skipInternal ? [] : internal.slice(0, MAX_INTERNAL_LINKS)).concat(external.slice(0, MAX_EXTERNAL_LINKS));
  dbg('probeLinks picked', picked.length, 'skipInternal', skipInternal);
  const results = await pool(picked, 4, async (url) => {
    dbg('probing', url);
    const r = await probe(url, { timeout: 7000, budget });
    dbg('probed', url, r.status, r.error || '');
    return r;
  }, deadline);
  dbg('probeLinks done');
  const done = results.filter(r => r && !r.skipped);
  return { checked: done.length, skipped: results.skipped || 0, skippedInternal: skipInternal, results: done };
}

async function scan(rawUrl, opts) {
  opts = opts || {};
  const onProgress = typeof opts.onProgress === 'function' ? opts.onProgress : () => {};
  const started = Date.now();
  const deadline = started + SCAN_DEADLINE_MS;
  const budget = { limit: MAX_REQUESTS_PER_SCAN, used: 0 };
  const step = (stage, pct, en, ar) => onProgress({ stage, pct, message: { en, ar } });

  step('validate', 5, 'Checking the address', 'جارٍ التحقق من العنوان');
  const safe = await assertSafe(rawUrl);

  step('fetch', 12, 'Requesting the page', 'جارٍ طلب الصفحة');
  const page = await safeGet(safe.url.href, { timeout: 15000, budget });
  if (page.status >= 400) {
    throw new ScanError('http_error', 'The site answered with HTTP ' + page.status + '. There is nothing to audit on this page.', { status: page.status });
  }

  step('parse', 26, 'Reading the HTML', 'جارٍ قراءة HTML');
  const doc = parse(page.text, page.finalUrl);
  const origin = new URL(page.finalUrl).origin;

  step('robots', 36, 'Checking robots.txt and sitemap', 'جارٍ فحص robots.txt وخريطة الموقع');
  const robots = await checkRobots(origin, budget);
  const sitemap = await checkSitemap(origin, robots, budget);

  step('assets', 50, 'Measuring a sample of page assets', 'جارٍ قياس عينة من أصول الصفحة');
  const assets = await sampleAssets(doc, page.finalUrl, deadline, budget);

  step('links', 66, 'Testing links', 'جارٍ اختبار الروابط');
  const links = await probeLinks(doc, page.finalUrl, robots, deadline, budget);

  step('checks', 84, 'Running the checks', 'جارٍ تشغيل الفحوصات');
  const ctx = {
    page: {
      finalUrl: page.finalUrl,
      status: page.status,
      headers: page.headers,
      bytes: page.bytes,
      truncated: page.truncated,
      httpVersion: page.httpVersion,
      timings: page.timings,
      redirects: page.redirects,
      tls: page.socket ? Object.assign({}, page.socket.cert || {}, { protocol: page.socket.protocol, cipher: page.socket.cipher, alpn: page.socket.alpn, certSource: page.socket.certSource || null }) : null
    },
    doc,
    html: page.text,
    robots,
    sitemap,
    resources: assets,
    linkProbes: links.results,
    report: { host: new URL(page.finalUrl).host }
  };

  const findings = [].concat(
    performanceChecks(ctx),
    seoChecks(ctx),
    securityChecks(ctx),
    linkChecks(ctx),
    uxChecks(ctx)
  );

  step('score', 94, 'Scoring', 'جارٍ حساب النتيجة');
  const scored = score(findings);
  const limits = notTestedChecks(ctx);

  const report = {
    id: crypto.createHash('sha1').update(page.finalUrl + started).digest('hex').slice(0, 12),
    scannedAt: new Date(started).toISOString(),
    durationMs: Date.now() - started,
    input: String(rawUrl),
    finalUrl: page.finalUrl,
    host: new URL(page.finalUrl).host,
    status: page.status,
    httpVersion: page.httpVersion,
    server: page.headers['server'] || null,
    poweredBy: page.headers['x-powered-by'] || null,
    bytes: page.bytes,
    truncated: page.truncated,
    timings: page.timings,
    redirects: page.redirects,
    tls: ctx.page.tls,
    doc: {
      title: doc.title, words: doc.words, headings: doc.headings.length,
      images: doc.images.length, links: doc.anchors.length, forms: doc.forms.length,
      scripts: doc.scripts.length, styles: doc.styles.length, ldJson: doc.ldJson
    },
    robots: { url: robots.url, status: robots.status, ok: robots.ok, disallowAll: robots.disallowAll },
    sitemap: { url: sitemap.url, status: sitemap.status, ok: sitemap.ok },
    assets: { sampled: assets.sampled, bytes: assets.bytes, failed: assets.failed, skipped: assets.skipped || 0, items: assets.items.slice(0, 6) },
    linkCheck: {
      checked: links.checked,
      skipped: links.skipped || 0,
      failed: links.results.filter(r => r.status >= 400 || r.status === 0).length,
      skippedInternal: links.skippedInternal,
      results: links.results.slice(0, 12)
    },
    scores: { overall: scored.overall, penalty: scored.totalPenalty, categories: scored.categories, counts: scored.counts, weights: scored.weights, formula: scored.formula },
    findings: findings.slice().sort((a, b) => b.weight - a.weight),
    limits,
    budget: { used: budget.used, limit: budget.limit, exhausted: budget.used >= budget.limit },
    engine: { name: 'Website Inspection Tool', version: '0.1.1', mode: 'server-side static scan, no browser' }
  };

  step('done', 100, 'Report ready', 'التقرير جاهز');
  return report;
}

module.exports = { scan, CATEGORIES };
