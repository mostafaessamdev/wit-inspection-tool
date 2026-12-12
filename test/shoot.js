/**
 * shoot.js - drives the real interface in Chrome: types a URL, runs the scan, waits for
 * the report, and screenshots it at desktop and phone width, in English and Arabic.
 * usage: node test/shoot.js [--only=gov.uk]
 */
const puppeteer = require('/downloads/build/node_modules/puppeteer-core');
const fs = require('fs');
const path = require('path');
const CHROME = '/downloads/chrome/chrome/linux-159.0.8154.59/chrome-linux64/chrome';
const BASE = 'http://127.0.0.1:8787';
const OUT = path.join(__dirname, 'shots');
const LOG = [];

const SITES = [
  { id: 'example', url: 'example.com' },
  { id: 'govuk', url: 'gov.uk' },
  { id: 'bakery', url: 'lapetiteboulange.com' },
  { id: 'news', url: 'bbc.com/news' },
  { id: 'badly-built', url: 'drudgereport.com' }
];
const onlyArg = (process.argv.find(a => a.startsWith('--only=')) || '').split('=')[1] || '';
const only = onlyArg ? onlyArg.split(',') : null;
function saveResults(results) {
  const payload = JSON.stringify({ ranAt: new Date().toISOString(), results, log: LOG }, null, 2);
  fs.writeFileSync(path.join(OUT, 'ui-test-results.json'), payload);
}

function log(m) { const l = '[' + new Date().toISOString().slice(11, 19) + '] ' + m; console.log(l); LOG.push(l); }

(async () => {
  fs.mkdirSync(OUT, { recursive: true });
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage', '--force-device-scale-factor=1'],
    defaultViewport: { width: 1440, height: 950 }
  });
  const page = await browser.newPage();
  page.on('pageerror', e => log('PAGEERROR ' + e.message.slice(0, 200)));
  page.on('console', m => { if (m.type() === 'error') log('CONSOLE ' + m.text().slice(0, 200)); });

  const results = [];
  for (const site of SITES) {
    if (only && !only.includes(site.id)) continue;
    const started = Date.now();
    try {
      await page.setViewport({ width: 1440, height: 950 });
      await page.goto(BASE, { waitUntil: 'load', timeout: 30000 });
      await page.waitForSelector('#urlInput');
      await page.click('#urlInput', { clickCount: 3 });
      await page.type('#urlInput', site.url, { delay: 8 });
      await page.click('#scanBtn');
      await new Promise(r => setTimeout(r, 1200));
      const progressShot = path.join(OUT, site.id + '-progress.png');
      if (await page.$('#progress:not([hidden])')) await page.screenshot({ path: progressShot });
      await page.waitForFunction(() => !document.getElementById('report').hidden || !document.getElementById('errorBox').hidden, { timeout: 120000, polling: 300 });
      const failed = await page.evaluate(() => !document.getElementById('errorBox').hidden);
      if (failed) {
        const msg = await page.evaluate(() => document.getElementById('errMsg').textContent);
        log(site.id + ' FAILED IN UI: ' + msg);
        results.push({ site: site.id, url: site.url, failed: true, message: msg });
        saveResults(results);
        await page.screenshot({ path: path.join(OUT, site.id + '-error.png') });
        continue;
      }
      const summary = await page.evaluate(() => {
        const score = document.getElementById('scoreVal').textContent;
        const counts = document.getElementById('counts').innerText.replace(/\n/g, ' | ');
        const findings = Array.from(document.querySelectorAll('.finding h3')).slice(0, 8).map(h => h.textContent);
        const cats = Array.from(document.querySelectorAll('.catCard')).map(c => c.innerText.replace(/\n/g, ' '));
        const meta = document.getElementById('rhMeta').innerText.replace(/\n/g, ' · ');
        return { score, counts, findings, cats, meta };
      });
      await page.evaluate(() => window.scrollTo(0, 0));
      await new Promise(r => setTimeout(r, 200));
      await page.screenshot({ path: path.join(OUT, site.id + '-desktop-en.png'), fullPage: true });
      // print stylesheet: this is what 'Download PDF' produces
      await page.pdf({ path: path.join(OUT, site.id + '-report.pdf'), format: 'A4', printBackground: true, margin: { top: '12mm', bottom: '12mm', left: '10mm', right: '10mm' } });
      await page.emulateMediaType('print');
      await page.screenshot({ path: path.join(OUT, site.id + '-print-en.png'), fullPage: true });
      await page.emulateMediaType('screen');
      // Arabic
      await page.evaluate(() => document.getElementById('langToggle').click());
      await new Promise(r => setTimeout(r, 400));
      const dir = await page.evaluate(() => document.documentElement.dir);
      await page.screenshot({ path: path.join(OUT, site.id + '-desktop-ar.png'), fullPage: true });
      // phone width, Arabic still on
      await page.setViewport({ width: 390, height: 844, isMobile: true, hasTouch: true, deviceScaleFactor: 2 });
      await new Promise(r => setTimeout(r, 400));
      await page.screenshot({ path: path.join(OUT, site.id + '-phone-ar.png'), fullPage: true });
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: path.join(OUT, site.id + '-phone-ar-top.png') });
      await page.evaluate(() => document.getElementById('langToggle').click());
      await new Promise(r => setTimeout(r, 300));
      await page.screenshot({ path: path.join(OUT, site.id + '-phone-en-top.png') });
      log(site.id + ' ok in ' + ((Date.now() - started) / 1000).toFixed(1) + 's score=' + summary.score + ' dir(ar)=' + dir);
      results.push({ site: site.id, url: site.url, ok: true, seconds: (Date.now() - started) / 1000, dir, ...summary });
      saveResults(results);
    } catch (e) {
      log(site.id + ' ERROR: ' + e.message.slice(0, 300) + ' | ' + String(e.stack || '').split('\n').slice(1, 4).join(' <- ').slice(0, 300));
      results.push({ site: site.id, url: site.url, error: e.message.slice(0, 300) });
      saveResults(results);
      try { await page.screenshot({ path: path.join(OUT, site.id + '-failure.png') }); } catch (e2) {}
    }
  }
  saveResults(results);
  await browser.close();
  console.log('DONE');
})().catch(e => { console.error('SHOOT ERROR', e.message); process.exit(1); });
