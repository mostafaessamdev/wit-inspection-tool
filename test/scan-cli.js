'use strict';
/**
 * scan-cli.js - run the engine without the interface, for testing and for the record.
 *   node test/scan-cli.js https://example.com
 *   node test/scan-cli.js example.com --json > out.json
 */
const { scan } = require('../lib/scanner');
const fs = require('fs');
const path = require('path');

const args = process.argv.slice(2);
const url = args.find(a => !a.startsWith('--'));
const asJson = args.includes('--json');
const outDir = path.join(__dirname, '..', 'test', 'results');

(async () => {
  if (!url) { console.error('usage: node test/scan-cli.js <url> [--json]'); process.exit(2); }
  try {
    const report = await scan(url, {
      onProgress: (p) => { if (!asJson) process.stderr.write('  ' + String(p.pct).padStart(3) + '% ' + p.stage + ' - ' + p.message.en + '\n'); }
    });
    if (asJson) { process.stdout.write(JSON.stringify(report, null, 2)); return; }
    console.log('\n=== ' + report.finalUrl + ' ===');
    console.log('status ' + report.status + ' | ' + report.httpVersion + ' | ' + Math.round(report.bytes / 1024) + ' KB | ' + report.durationMs + ' ms scan');
    console.log('score ' + report.scores.overall + '  (penalty ' + report.scores.penalty + ')');
    Object.values(report.scores.categories).forEach(c => {
      console.log('  ' + String(c.score).padStart(3) + '  ' + c.label.en.padEnd(22) + ' penalty ' + c.penalty);
    });
    console.log('findings: ' + Object.entries(report.scores.counts).map(([k, v]) => k + '=' + v).join(' '));
    console.log('\n' + report.findings.filter(f => f.severity !== 'info').map(f => '[' + f.severity + '] ' + f.title.en + '  (' + f.basis + ')').join('\n'));
    fs.mkdirSync(outDir, { recursive: true });
    const file = path.join(outDir, report.id + '.json');
    fs.writeFileSync(file, JSON.stringify(report, null, 2));
    console.log('\nsaved ' + file);
  } catch (e) {
    console.error('SCAN FAILED: ' + (e.code || '') + ' ' + e.message);
    if (e.detail) console.error(JSON.stringify(e.detail));
    process.exit(1);
  }
})();
