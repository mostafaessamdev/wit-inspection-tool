'use strict';
/**
 * app.js - the whole front end. One file, no framework, no CDN.
 * It talks to one endpoint (POST /api/scan) which streams newline-delimited JSON:
 * progress lines first, then either a report or an error. Nothing is mocked: if the
 * stream ends without a report, the interface says so instead of inventing one.
 */
(function () {
  const $ = (id) => document.getElementById(id);
  const state = { lang: 'en', report: null, filterSev: 'all', filterCat: 'all', scanning: false, stages: [], allowlist: [] };

  const S = {
    en: {
      'nav.how': 'How it works', 'nav.checks': 'What we check', 'nav.limits': 'Limits',
      'hero.eyebrow': 'Real scan, not a mock report',
      'hero.title': 'Find out what is actually wrong with a website.',
      'hero.sub': 'Enter a URL. We fetch the page the way a browser does, measure what a server can measure, and show you the problems that matter with the exact fix for each one.',
      'hero.inputLabel': 'Website address', 'hero.cta': 'Scan the page',
      'hero.hint': 'Public pages only. No login, no account, nothing stored after you close the tab.',
      'hero.try': 'Try:', 'hero.mockOutOf': '/ 100',
      'hero.mock1': 'robots.txt blocks every crawler', 'hero.mock2': '4 scripts in the head block the page', 'hero.mock3': '12 images have no alt text',
      'hero.mockFoot': 'Every line traced to a real measurement',
      'sev.critical': 'Critical', 'sev.high': 'High', 'sev.medium': 'Medium', 'sev.low': 'Low', 'sev.info': 'Note',
      'progress.title': 'Scanning the page', 'progress.hint': 'Each step below is a real request. Nothing is animated for effect.',
      'err.title': 'That page could not be scanned', 'err.retry': 'Try another address',
      'report.title': 'Inspection report', 'report.outOf': '/ 100', 'report.pdf': 'Download PDF', 'report.again': 'Scan another page',
      'limits.title': 'What this scan could not check',
      'limits.lead': 'A server-side scan sees the HTML, the headers, the certificate and the links. It does not run a browser. These limits are printed here on purpose, not hidden in a footnote.',
      'method.title': 'How the score is calculated',
      'how.title': 'How it works', 'how.s1t': 'You paste a URL', 'how.s1p': 'Only public http and https addresses. Internal networks, localhost and private IPs are refused before any request is made.',
      'how.s2t': 'The server scans it', 'how.s2p': 'It fetches the page, reads the headers and certificate, measures the timing, samples the assets and tests a set of links. Real requests, real answers.',
      'how.s3t': 'You get the report', 'how.s3p': 'Problems ordered by severity, each with what we saw, why it matters and how to fix it. In English or Arabic, ready to print as PDF.',
      'checks.title': 'What one scan looks at',
      'checks.perf': 'Performance', 'checks.perfp': 'Time to first byte, HTML weight, compression, HTTP version, redirect chains, render-blocking files, and the weight of a sample of assets.',
      'checks.seo': 'Technical SEO', 'checks.seop': 'Title, description, headings, canonical, robots meta, language, viewport, Open Graph, structured data, robots.txt and sitemap.',
      'checks.links': 'Links', 'checks.linksp': 'A sample of internal and external links is actually requested, and every failure is listed with the status code.',
      'checks.sec': 'Security exposure', 'checks.secp': 'HTTPS, HSTS, CSP, frame protection, MIME sniffing, referrer policy, cookie flags, TLS version and certificate expiry, mixed content.',
      'checks.ux': 'UX and accessibility', 'checks.uxp': 'Viewport and zoom rules, image alt text and dimensions, form labels, landmarks, small inline text.',
      'checks.honest': 'Honesty', 'checks.honestp': 'Every finding is tagged measured, inferred or not tested. Nothing is compared with other sites and no number is invented.',
      'footer.left': 'Inspect - a real scanner, not a demo.',
      'filter.all': 'All', 'filter.allCats': 'All areas',
      'report.scanned': 'Scanned', 'report.took': 'took', 'report.http': 'HTTP version', 'report.weight': 'HTML weight', 'report.redirects': 'Redirects',
      'report.issues': 'open issues', 'report.penalty': 'points deducted', 'report.why': 'Why it matters', 'report.what': 'What to do',
      'report.evidence': 'What we saw', 'report.basis': 'Basis',
      'report.empty': 'No findings in this filter.',
      'report.math': 'Score = 100 minus the deductions below. Nothing is normalised or compared with another site.',
      'report.tls': 'Certificate valid to', 'report.noTls': 'no certificate, page is not HTTPS', 'report.tlsNotRead': 'certificate not read on this scan', 'report.tlsVer': 'TLS',
      'report.links': 'Links tested', 'report.linksFailed': 'failed', 'report.assets': 'Assets sampled',
      'method.measured': 'Measured', 'method.measuredP': 'read from a real response, certificate or DNS answer during this scan.',
      'method.inferred': 'Inferred', 'method.inferredP': 'derived from the HTML the server returned, not observed in a browser.',
      'method.nottested': 'Not tested', 'method.nottestedP': 'outside what this scan can see, stated instead of guessed.',
      'method.weights': 'Deductions', 'method.weightsP': 'critical 10, high 6, medium 3, low 1, notes 0.',
      'cat.findings': 'findings',
      'progress.stage': 'Step',
      'copy.ok': 'Copied',
      'prepare.title': 'Put your name on it',
      'prepare.sub': 'These two fields only change the printed PDF. Nothing is stored.',
      'prepare.by': 'Your name or studio',
      'prepare.for': 'Client name (optional)',
      'print.report': 'Website inspection report',
      'print.prepared': 'Prepared by',
      'print.for': 'Prepared for',
      'print.date': 'Scan date',
      'print.score': 'Overall score',
      'err.allowlist': 'This is a private preview. Only these sites can be scanned: '
    },
    ar: {
      'nav.how': 'كيف يعمل', 'nav.checks': 'ما نفحصه', 'nav.limits': 'الحدود',
      'hero.eyebrow': 'فحص حقيقي وليس تقريرًا وهميًا',
      'hero.title': 'اعرف ما الخطأ الفعلي في أي موقع.',
      'hero.sub': 'أدخل رابطًا. نجلب الصفحة كما يفعل المتصفح، ونقيس ما يمكن للخادم قياسه، ونعرض المشاكل المهمة مع الإصلاح الدقيق لكل واحدة.',
      'hero.inputLabel': 'عنوان الموقع', 'hero.cta': 'افحص الصفحة',
      'hero.hint': 'الصفحات العامة فقط. بدون تسجيل دخول أو حساب، ولا يُحفظ شيء بعد إغلاق التبويب.',
      'hero.try': 'جرّب:', 'hero.mockOutOf': '/ 100',
      'hero.mock1': 'ملف robots.txt يمنع كل الزواحف', 'hero.mock2': '4 سكربتات في الرأس تعيق الصفحة', 'hero.mock3': '12 صورة بدون نص بديل',
      'hero.mockFoot': 'كل سطر مرتبط بقياس حقيقي',
      'sev.critical': 'حرج', 'sev.high': 'مرتفع', 'sev.medium': 'متوسط', 'sev.low': 'منخفض', 'sev.info': 'ملاحظة',
      'progress.title': 'جارٍ فحص الصفحة', 'progress.hint': 'كل خطوة أدناه طلب حقيقي، ولا شيء محرك لأجل العرض.',
      'err.title': 'لم نتمكن من فحص هذه الصفحة', 'err.retry': 'جرّب عنوانًا آخر',
      'report.title': 'تقرير الفحص', 'report.outOf': '/ 100', 'report.pdf': 'تنزيل PDF', 'report.again': 'افحص صفحة أخرى',
      'limits.title': 'ما لم يستطع هذا الفحص فحصه',
      'limits.lead': 'الفحص من جهة الخادم يرى HTML والترويسات والشهادة والروابط، ولا يشغّل متصفحًا. هذه الحدود مكتوبة هنا عن قصد وليست في هامش مخفي.',
      'method.title': 'كيف تُحسب النتيجة',
      'how.title': 'كيف يعمل', 'how.s1t': 'تلصق رابطًا', 'how.s1p': 'عناوين http و https العامة فقط. الشبكات الداخلية وlocalhost والعناوين الخاصة تُرفض قبل إرسال أي طلب.',
      'how.s2t': 'الخادم يفحصه', 'how.s2p': 'يجلب الصفحة، ويقرأ الترويسات والشهادة، ويقيس الزمن، ويعاين الأصول، ويختبر مجموعة روابط. طلبات حقيقية وإجابات حقيقية.',
      'how.s3t': 'تستلم التقرير', 'how.s3p': 'المشاكل مرتبة بالخطورة، كل واحدة بما وجدناه ولماذا تهم وكيف تُصلح. بالعربية أو الإنجليزية وجاهزة للطباعة PDF.',
      'checks.title': 'ما يفحصه الفحص الواحد',
      'checks.perf': 'الأداء', 'checks.perfp': 'زمن أول بايت، وحجم HTML، والضغط، وإصدار HTTP، وسلاسل التحويل، والملفات المعيقة، ووزن عينة من الأصول.',
      'checks.seo': 'SEO تقني', 'checks.seop': 'العنوان والوصف والعناوين الداخلية وcanonical وrobots واللغة وviewport وOpen Graph والبيانات المنظمة وrobots.txt وخريطة الموقع.',
      'checks.links': 'الروابط', 'checks.linksp': 'عينة من الروابط الداخلية والخارجية تُطلب فعليًا، وكل فشل يُدرج مع رمز الحالة.',
      'checks.sec': 'الانكشاف الأمني', 'checks.secp': 'HTTPS و HSTS و CSP وحماية الإطار وsniffing وسياسة المُحيل وخصائص الكوكيز وإصدار TLS وانتهاء الشهادة والمحتوى المختلط.',
      'checks.ux': 'التجربة والوصول', 'checks.uxp': 'قواعد viewport والتكبير، والنص البديل وأبعاد الصور، وعناوين الحقول، والمناطق، والنصوص الصغيرة.',
      'checks.honest': 'الصدق', 'checks.honestp': 'كل ملاحظة معلّمة: مقاسة أو مستنتجة أو غير مفحوصة. لا مقارنة بمواقع أخرى ولا رقم مختلق.',
      'footer.left': 'Inspect - فاحص حقيقي وليس عرضًا تجريبيًا.',
      'filter.all': 'الكل', 'filter.allCats': 'كل المحاور',
      'report.scanned': 'تاريخ الفحص', 'report.took': 'استغرق', 'report.http': 'إصدار HTTP', 'report.weight': 'حجم HTML', 'report.redirects': 'التحويلات',
      'report.issues': 'مشكلة قائمة', 'report.penalty': 'نقطة مخصومة', 'report.why': 'لماذا يهم', 'report.what': 'ما يجب عمله',
      'report.evidence': 'ما وجدناه', 'report.basis': 'الأساس',
      'report.empty': 'لا توجد ملاحظات في هذا التصنيف.',
      'report.math': 'النتيجة = 100 ناقص الخصومات أدناه. بدون معايرة ولا مقارنة بموقع آخر.',
      'report.tls': 'الشهادة صالحة حتى', 'report.noTls': 'لا شهادة، الصفحة ليست HTTPS', 'report.tlsNotRead': 'لم تُقرأ الشهادة في هذا الفحص', 'report.tlsVer': 'TLS',
      'report.links': 'روابط مفحوصة', 'report.linksFailed': 'فشلت', 'report.assets': 'أصول معاينة',
      'method.measured': 'مقاس', 'method.measuredP': 'مقروء من رد حقيقي أو شهادة أو إجابة DNS أثناء هذا الفحص.',
      'method.inferred': 'مستنتج', 'method.inferredP': 'مستنتج من HTML الذي أعاده الخادم، ولم يُلاحظ في متصفح.',
      'method.nottested': 'غير مفحوص', 'method.nottestedP': 'خارج ما يمكن لهذا الفحص رؤيته، مذكور بدلًا من تخمينه.',
      'method.weights': 'الخصومات', 'method.weightsP': 'حرج 10، مرتفع 6، متوسط 3، منخفض 1، ملاحظات 0.',
      'cat.findings': 'ملاحظات',
      'progress.stage': 'خطوة',
      'copy.ok': 'تم النسخ',
      'prepare.title': 'ضع اسمك على التقرير',
      'prepare.sub': 'هذان الحقلان يغيّران ملف PDF المطبوع فقط، ولا يُحفظ شيء.',
      'prepare.by': 'اسمك أو اسم الاستوديو',
      'prepare.for': 'اسم العميل (اختياري)',
      'print.report': 'تقرير فحص موقع',
      'print.prepared': 'أُعِدَّ بواسطة',
      'print.for': 'أُعِدَّ لـ',
      'print.date': 'تاريخ الفحص',
      'print.score': 'النتيجة الإجمالية',
      'err.allowlist': 'هذه نسخة تجريبية خاصة. يمكن فحص هذه المواقع فقط: '
    }
  };

  const SEV = ['critical', 'high', 'medium', 'low', 'info'];
  const t = (k) => (S[state.lang] && S[state.lang][k]) || S.en[k] || k;
  function fixPlural(text) {
    // Findings are written as "1 script(s)" so the same string works for any count.
    // Fix the English at render time: 1 script / 2 scripts.
    return String(text).replace(/\b(\d+)\s+([A-Za-z][A-Za-z-]*)\(s\)/g,
      (m, n, w) => (Number(n) === 1 ? n + ' ' + w : n + ' ' + w + 's'));
  }
  const pick = (obj) => fixPlural((obj && (obj[state.lang] || obj.en)) || '');

  /* ---------- language ---------- */
  function applyLang() {
    const ar = state.lang === 'ar';
    document.documentElement.lang = state.lang;
    document.documentElement.dir = ar ? 'rtl' : 'ltr';
    document.title = ar ? 'Inspect - تقارير فحص المواقع' : 'Inspect - website inspection reports';
    document.querySelectorAll('[data-i18n]').forEach(el => { el.textContent = t(el.getAttribute('data-i18n')); });
    $('langToggle').textContent = ar ? 'English' : 'العربية';
    renderBanner();
    if (state.report) renderReport(state.report);
  }

  /* ---------- scan ---------- */
  function setStage(name, pct, message) {
    const list = $('stageList');
    if (!state.stages.includes(name)) {
      state.stages.push(name);
      const li = document.createElement('li');
      li.dataset.stage = name;
      li.innerHTML = '<span class="tick">&#10003;</span><span class="label"></span>';
      list.appendChild(li);
    }
    list.querySelectorAll('li').forEach(li => {
      const isCurrent = li.dataset.stage === name;
      li.classList.toggle('active', isCurrent);
      li.classList.remove('done');
      if (state.stages.indexOf(li.dataset.stage) < state.stages.indexOf(name)) li.classList.add('done');
      const label = li.querySelector('.label');
      if (li.dataset.stage === name && message) label.textContent = pick(message);
      else if (!label.textContent) label.textContent = li.dataset.stage;
    });
    $('progressPct').textContent = pct + '%';
    $('progressBar').style.width = pct + '%';
  }

  async function startScan(rawUrl) {
    if (state.scanning) return;
    const url = (rawUrl || $('urlInput').value || '').trim();
    if (!url) { $('urlInput').focus(); return; }
    state.scanning = true;
    state.stages = [];
    state.report = null;
    $('report').hidden = true;
    $('errorBox').hidden = true;
    $('progress').hidden = false;
    $('stageList').innerHTML = '';
    $('progressUrl').textContent = url;
    $('progressPct').textContent = '0%';
    $('progressBar').style.width = '0%';
    $('scanBtn').disabled = true;
    $('progress').scrollIntoView({ behavior: 'smooth', block: 'center' });

    try {
      const res = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url })
      });
      if (!res.ok) {
        const j = await res.json().catch(() => ({}));
        throw Object.assign(new Error(j.message || ('The scanner answered with HTTP ' + res.status)), { code: j.error || ('http_' + res.status) });
      }
      const reader = res.body.getReader();
      const dec = new TextDecoder();
      let buf = '';
      let gotReport = false;
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let nl;
        while ((nl = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, nl).trim();
          buf = buf.slice(nl + 1);
          if (!line) continue;
          let msg;
          try { msg = JSON.parse(line); } catch (e) { continue; }
          if (msg.type === 'progress') setStage(msg.stage, msg.pct, msg.message);
          else if (msg.type === 'report') { gotReport = true; state.report = msg.report; }
          else if (msg.type === 'error') throw Object.assign(new Error(msg.message || 'The scan failed.'), { code: msg.code, hint: msg.hint });
        }
      }
      if (!gotReport) throw new Error('The scan ended without a report. Nothing is shown rather than a guess.');
      $('progress').hidden = true;
      renderReport(state.report);
      $('report').hidden = false;
      $('report').scrollIntoView({ behavior: 'smooth', block: 'start' });
    } catch (e) {
      $('progress').hidden = true;
      $('errMsg').textContent = (e.code === 'not_allowlisted'
        ? t('err.allowlist') + (state.allowlist.length ? state.allowlist.join(state.lang === 'ar' ? '، ' : ', ') : '')
        : (e.message || 'The scan failed.'));
      $('errHint').textContent = e.hint || (e.code === 'rate_limited' ? 'This is the free scan limit for one address.' : 'Nothing was invented to fill the gap: fix the address or try again in a moment.');
      $('errorBox').hidden = false;
    } finally {
      state.scanning = false;
      $('scanBtn').disabled = false;
    }
  }

  /* ---------- render ---------- */
  function sevPill(sev) { return '<span class="pill ' + (sev === 'critical' ? 'crit' : sev === 'high' ? 'high' : sev === 'medium' ? 'med' : sev === 'low' ? 'low' : 'info') + '">' + t('sev.' + sev) + '</span>'; }

  function renderReport(r) {
    const lang = state.lang;
    // The URL is Latin text inside a page that may be RTL: isolated so an Arabic report
    // does not reorder it into "/https://..." on screen.
    $('rhUrl').innerHTML = '<bdi dir="ltr">' + escapeHtml(r.finalUrl) + '</bdi>';
    // Three states, never two: a certificate we read, a certificate we could not read on an
    // https page (a gap in this scan, said plainly), and a page that is not https at all.
    const isHttps = String(r.finalUrl || '').toLowerCase().startsWith('https://');
    const tls = r.tls && r.tls.validTo
      ? t('report.tls') + ' ' + new Date(r.tls.validTo).toLocaleDateString(lang === 'ar' ? 'ar-EG-u-nu-latn' : 'en-GB')
      : (isHttps ? t('report.tlsNotRead') : t('report.noTls'));
    $('rhMeta').innerHTML = [
      t('report.scanned') + ': ' + new Date(r.scannedAt).toLocaleString(lang === 'ar' ? 'ar-EG-u-nu-latn' : 'en-GB'),
      t('report.took') + ' ' + (r.durationMs / 1000).toFixed(1) + 's',
      t('report.http') + ': ' + (r.httpVersion || '?'),
      r.tls && r.tls.protocol ? t('report.tlsVer') + ': ' + String(r.tls.protocol).replace(/^TLSv/, '') : null,
      t('report.weight') + ': ' + Math.round(r.bytes / 1024) + ' KB',
      r.redirects && r.redirects.length ? t('report.redirects') + ': ' + r.redirects.length : null,
      tls
    ].filter(Boolean).map(x => '<span>' + escapeHtml(x) + '</span>').join('');

    const score = r.scores.overall;
    $('scoreVal').textContent = score;
    const arc = $('dialArc');
    const c = 2 * Math.PI * 52;
    arc.setAttribute('stroke-dasharray', ((c * score) / 100).toFixed(1) + ' ' + c.toFixed(1));
    arc.setAttribute('stroke', score >= 80 ? '#15803d' : score >= 55 ? '#b45309' : '#b91c1c');

    $('counts').innerHTML = SEV.filter(s => r.scores.counts[s]).map(s =>
      '<span class="count">' + sevPill(s) + '<b>' + r.scores.counts[s] + '</b> ' + t('report.issues') + '</span>'
    ).join('') + '<span class="count">' + t('report.penalty') + ': <b>' + r.scores.penalty + '</b></span>';
    // The total is shown with its own arithmetic, so nobody has to take the number on trust
    // or read the five category scores as an average that produces it.
    const mathEl = $('mathLine');
    if (mathEl) {
      mathEl.innerHTML = escapeHtml(t('report.math')) + ' <b dir="ltr">100 \u2212 ' + r.scores.penalty + ' = ' + r.scores.overall + '</b>';
    }

    const cats = Object.values(r.scores.categories);
    $('catGrid').innerHTML = cats.map(cat => {
      const open = cat.findings.filter(f => f.severity !== 'info').length;
      return '<div class="catCard"><div class="top"><span class="name">' + escapeHtml(pick(cat.label)) + '</span><span class="val">' + cat.score + '</span></div>' +
        '<div class="track"><div class="fill" style="width:' + cat.score + '%;background:' + (cat.score >= 80 ? '#15803d' : cat.score >= 55 ? '#b45309' : '#b91c1c') + '"></div></div>' +
        '<div class="det">' + open + ' ' + t('cat.findings') + ' · -' + cat.penalty + '</div></div>';
    }).join('');

    // filters
    $('filters').innerHTML = ['all'].concat(SEV).map(s =>
      '<button class="fBtn' + (state.filterSev === s ? ' on' : '') + '" data-sev="' + s + '">' + (s === 'all' ? t('filter.all') : t('sev.' + s)) + '</button>'
    ).join('');
    $('catFilters').innerHTML = ['all'].concat(cats.map(c => c.id)).map(id =>
      '<button class="fBtn' + (state.filterCat === id ? ' on' : '') + '" data-cat="' + id + '">' + (id === 'all' ? t('filter.allCats') : escapeHtml(pick((cats.find(c => c.id === id) || {}).label))) + '</button>'
    ).join('');

    renderFindings(r);

    $('limitGrid').innerHTML = (r.limits || []).map(l =>
      '<div class="limitCard"><h4>' + escapeHtml(pick(l.title)) + '</h4><p>' + escapeHtml(pick(l.evidence)) + '</p>' +
      '<p class="fix">' + escapeHtml(pick(l.explanation)) + '</p></div>').join('');

    $('methodFormula').textContent = pick(r.scores.formula);
    $('methodGrid').innerHTML = [
      ['measured', 'method.measured', 'method.measuredP'],
      ['inferred', 'method.inferred', 'method.inferredP'],
      ['not-tested', 'method.nottested', 'method.nottestedP'],
      ['weights', 'method.weights', 'method.weightsP']
    ].map(([k, title, body]) => '<div class="methodCard"><b>' + t(title) + '</b><span>' + t(body) + '</span></div>').join('');
    renderPrintCover(r);
  }

  function renderBanner() {
    const b = $('previewBanner');
    if (!b) return;
    if (!state.allowlist.length) { b.hidden = true; return; }
    b.hidden = false;
    b.innerHTML = state.lang === 'ar'
      ? '<b>نسخة تجريبية خاصة</b> - يمكن فحص هذه المواقع فقط: ' + state.allowlist.join('، ')
      : '<b>Private preview</b> - only these sites can be scanned: ' + state.allowlist.join(', ');
  }

  function renderPrintCover(r) {
    const by = ($('preparedBy').value || '').trim();
    const client = ($('clientName').value || '').trim();
    const lang = state.lang;
    const dateStr = new Date(r.scannedAt).toLocaleString(lang === 'ar' ? 'ar-EG-u-nu-latn' : 'en-GB');
    $('printCover').innerHTML =
      '<div class="pcTop">' + (by ? '<span class="pcBrand">' + escapeHtml(by) + '</span>' : '<span></span>') +
      '<span class="pcTool">Inspect v0.1.1 · server-side scan · no browser</span></div>' +
      '<h1>' + t('print.report') + '</h1>' +
      '<div class="pcMeta">' +
      '<span><b>' + escapeHtml(r.finalUrl) + '</b></span>' +
      '<span>' + t('print.date') + ': ' + escapeHtml(dateStr) + '</span>' +
      (client ? '<span>' + t('print.for') + ': ' + escapeHtml(client) + '</span>' : '') +
      '<span>' + t('print.score') + ': <b>' + r.scores.overall + ' / 100</b></span>' +
      '</div>';
  }

  function renderFindings(r) {
    const list = (r.findings || []).filter(f =>
      (state.filterSev === 'all' || f.severity === state.filterSev) &&
      (state.filterCat === 'all' || f.category === state.filterCat)
    );
    if (!list.length) {
      $('findings').innerHTML = '<p class="lead">' + t('report.empty') + '</p>';
      return;
    }
    $('findings').innerHTML = list.map(f => {
      const basisClass = f.basis === 'measured' ? 'measured' : f.basis === 'inferred' ? 'inferred' : 'not-tested';
      return '<article class="finding ' + f.severity + '">' +
        '<div class="fTop"><h3>' + escapeHtml(pick(f.title)) + '</h3>' +
        '<div class="tags">' + sevPill(f.severity) + '<span class="tag ' + basisClass + '">' + escapeHtml(basisLabel(f.basis)) + '</span></div></div>' +
        '<div class="evidence">' + escapeHtml(pick(f.evidence)) + '</div>' +
        '<div class="fBody">' +
        '<div><div class="lbl">' + t('report.why') + '</div><p>' + escapeHtml(pick(f.impact)) + '</p>' +
        '<p style="margin-top:6px;color:var(--muted);font-size:12.8px">' + escapeHtml(pick(f.explanation)) + '</p></div>' +
        '<div><div class="lbl">' + t('report.what') + '</div><p>' + escapeHtml(pick(f.fix)) + '</p></div>' +
        '</div></article>';
    }).join('');
  }

  function basisLabel(b) {
    if (b === 'measured') return t('method.measured');
    if (b === 'inferred') return t('method.inferred');
    return t('method.nottested');
  }

  function escapeHtml(s) {
    return String(s === null || s === undefined ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  /* ---------- events ---------- */
  $('scanForm').addEventListener('submit', (e) => { e.preventDefault(); startScan(); });
  document.querySelectorAll('[data-sample]').forEach(b => b.addEventListener('click', () => {
    $('urlInput').value = b.getAttribute('data-sample').replace(/^https?:\/\//, '');
    startScan(b.getAttribute('data-sample'));
  }));
  $('langToggle').addEventListener('click', () => { state.lang = state.lang === 'ar' ? 'en' : 'ar'; applyLang(); });
  $('printBtn').addEventListener('click', () => window.print());
  $('newScan').addEventListener('click', () => {
    $('report').hidden = true; state.report = null;
    $('urlInput').value = ''; $('urlInput').focus();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  });
  $('errRetry').addEventListener('click', () => { $('errorBox').hidden = true; $('urlInput').focus(); window.scrollTo({ top: 0, behavior: 'smooth' }); });
  document.addEventListener('click', (e) => {
    const sevBtn = e.target.closest('[data-sev]');
    if (sevBtn) { state.filterSev = sevBtn.getAttribute('data-sev'); renderReport(state.report); return; }
    const catBtn = e.target.closest('[data-cat]');
    if (catBtn) { state.filterCat = catBtn.getAttribute('data-cat'); renderReport(state.report); return; }
  });

  ['preparedBy', 'clientName'].forEach(id => {
    const el = $(id);
    if (el) el.addEventListener('input', () => { if (state.report) renderPrintCover(state.report); });
  });
  fetch('/api/health').then(r => r.json()).then(j => {
    $('footVersion').textContent = 'v' + j.version + ' · ' + j.limitPerHour + ' scans/hour per address';
    state.allowlist = j.allowlist || [];
    renderBanner();
  }).catch(() => {});
  applyLang();
})();
