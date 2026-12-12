/**
 * demo-allowlist.js - the "private preview" run: server started with WIT_ALLOWLIST set to one
 * site, interface switched to Arabic, one scan, screenshots of the banner and the report.
 */
const puppeteer = require('/downloads/build/node_modules/puppeteer-core');
const { spawn } = require('child_process');
const path = require('path');
const CHROME = '/downloads/chrome/chrome/linux-159.0.8154.59/chrome-linux64/chrome';
const OUT = path.join(__dirname, 'shots');
const PORT = '8795';
const ALLOW = 'lapetiteboulange.com';

(async () => {
  const server = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
    env: Object.assign({}, process.env, { PORT, WIT_ALLOWLIST: ALLOW }),
    stdio: ['ignore', 'pipe', 'pipe']
  });
  server.stdout.on('data', d => process.stdout.write('[server] ' + d));
  await new Promise(r => setTimeout(r, 1500));

  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
    defaultViewport: { width: 390, height: 844, isMobile: true, hasTouch: true, deviceScaleFactor: 2 }
  });
  const page = await browser.newPage();
  page.on('pageerror', e => console.log('PAGEERROR', e.message));
  await page.goto('http://127.0.0.1:' + PORT, { waitUntil: 'load' });
  await page.evaluate(() => document.getElementById('langToggle').click());
  await new Promise(r => setTimeout(r, 400));
  console.log('banner:', await page.evaluate(() => { const b = document.getElementById('previewBanner'); return b.hidden ? 'hidden' : b.innerText; }));
  await page.screenshot({ path: path.join(OUT, 'demo-ar-home.png') });

  // a domain outside the allowlist must be refused by the server, and the UI must say so
  await page.type('#urlInput', 'gov.uk');
  await page.click('#scanBtn');
  await page.waitForFunction(() => !document.getElementById('errorBox').hidden, { timeout: 30000 });
  console.log('refusal message:', await page.evaluate(() => document.getElementById('errMsg').textContent));
  await page.screenshot({ path: path.join(OUT, 'demo-ar-refused.png') });

  // the allowlisted site
  await page.evaluate(() => { document.getElementById('errorBox').hidden = true; });
  await page.evaluate(() => { const i = document.getElementById('urlInput'); i.value = ''; });
  await page.type('#urlInput', ALLOW);
  await page.click('#scanBtn');
  await page.waitForFunction(() => !document.getElementById('report').hidden, { timeout: 90000, polling: 250 });
  await page.evaluate(() => window.scrollTo(0, 0));
  await new Promise(r => setTimeout(r, 500));
  await page.screenshot({ path: path.join(OUT, 'demo-ar-report.png'), fullPage: true });
  await page.pdf({ path: path.join(OUT, 'demo-ar-report.pdf'), format: 'A4', printBackground: true, margin: { top: '12mm', bottom: '12mm', left: '10mm', right: '10mm' } });

  // phone-width shot of the report: same viewport, no reload, still Arabic
  await page.evaluate(() => window.scrollTo(0, 0));
  await new Promise(r => setTimeout(r, 300));
  await page.screenshot({ path: path.join(OUT, 'demo-ar-phone.png') });
  await page.evaluate(() => window.scrollTo(0, 700));
  await page.screenshot({ path: path.join(OUT, 'demo-ar-phone-report.png') });
  console.log('score:', await page.evaluate(() => document.getElementById('scoreVal').textContent));

  await browser.close();
  server.kill();
  console.log('DEMO DONE');
})().catch(e => { console.error('ERR', e.message); process.exit(1); });
