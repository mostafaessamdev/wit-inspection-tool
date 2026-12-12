'use strict';
/**
 * checks-net.js - security (headers, TLS, cookies, mixed content), links (real probes)
 * and the static UX / accessibility checks. Same finding shape as checks-page.js.
 */
const { F, L, shortUrl } = require('./checks-page');
const { mixedContent } = require('./parse');

/* ------------------------------------------------------------------ security */
function securityChecks(ctx) {
  const out = [];
  const h = ctx.page.headers || {};
  const isHttps = ctx.page.finalUrl.startsWith('https://');
  // An https address that redirects down to http is a stronger claim than "no https",
  // and it must show the hop that did it rather than just the final URL.
  const downgrade = (ctx.page.redirects || []).find(r => /^https:/i.test(r.from || '') && /^http:/i.test(r.to || ''));

  if (!isHttps) {
    out.push(F('sec.https', 'security', 'critical', 'measured',
      L('The page is served over plain HTTP', 'الصفحة تُقدَّم عبر HTTP غير مشفّر'),
      L(downgrade
        ? 'The https address redirected to plain http: ' + downgrade.from + ' -> ' + downgrade.to + ' (HTTP ' + downgrade.status + ').'
        : 'Final URL: ' + ctx.page.finalUrl,
        downgrade
        ? 'عنوان https تحوّل إلى http غير مشفّر: ' + downgrade.from + ' -> ' + downgrade.to + ' (HTTP ' + downgrade.status + ').'
        : 'العنوان النهائي: ' + ctx.page.finalUrl),
      L('Chrome labels the site "Not secure" next to the address, and every form input travels in clear text.', 'كروم يضع علامة "غير آمن" بجانب العنوان، وكل ما يكتبه الزائر في النماذج ينتقل كنص مكشوف.'),
      L('Without HTTPS nothing between the visitor and the server is private, including passwords and contact forms.', 'بدون HTTPS لا شيء بين الزائر والخادم خاص، بما في ذلك كلمات المرور ونماذج التواصل.'),
      L('Install a free certificate (Let\'s Encrypt or the host\'s one-click option) and redirect all http to https with one hop.', 'ثبّت شهادة مجانية (Let\'s Encrypt أو خيار الاستضافة) وحوّل كل http إلى https بخطوة واحدة.')));
  }

  const hsts = h['strict-transport-security'];
  if (isHttps && !hsts) {
    out.push(F('sec.hsts', 'security', 'medium', 'measured',
      L('No HSTS header', 'لا توجد ترويسة HSTS'),
      L('Strict-Transport-Security is missing.', 'ترويسة Strict-Transport-Security غير موجودة.'),
      L('The first request of a visit can still go over http and be intercepted before the redirect happens.', 'أول طلب في الزيارة قد يمر عبر http ويُعترض قبل حدوث التحويل.'),
      L('HSTS tells the browser to refuse http for this domain from then on.', 'HSTS تخبر المتصفح أن يرفض http لهذا النطاق من بعد ذلك.'),
      L('Add: Strict-Transport-Security: max-age=31536000; includeSubDomains', 'أضف: Strict-Transport-Security: max-age=31536000; includeSubDomains')));
  }

  const csp = h['content-security-policy'];
  if (!csp) {
    out.push(F('sec.csp', 'security', 'medium', 'measured',
      L('No Content-Security-Policy', 'لا توجد سياسة أمان المحتوى'),
      L('No content-security-policy header was returned.', 'لم تُعَد ترويسة content-security-policy.'),
      L('Any injected script, including one from a compromised plugin, runs with full access to the page.', 'أي سكربت محقون، بما فيه من إضافة مخترقة، يعمل بكامل صلاحيات الصفحة.'),
      L('CSP is the main defence against cross-site scripting. Without it the browser has no rule to block injected code.', 'CSP هي الدفاع الأساسي ضد حقن السكربتات، وبدونها لا يملك المتصفح قاعدة لمنع الكود المحقون.'),
      L('Start with a report-only policy, then enforce: default-src \'self\'; script-src \'self\' plus the hosts you really use.', 'ابدأ بسياسة تقرير فقط ثم فرضها: default-src \'self\'؛ و script-src \'self\' مع النطاقات المستخدمة فعلًا.')));
  }

  const xfo = h['x-frame-options'];
  const frameAncestors = csp && /frame-ancestors/i.test(csp);
  if (!xfo && !frameAncestors) {
    out.push(F('sec.clickjacking', 'security', 'medium', 'measured',
      L('The page can be embedded in any other site', 'يمكن تضمين الصفحة في أي موقع آخر'),
      L('Neither X-Frame-Options nor CSP frame-ancestors was found.', 'لا X-Frame-Options ولا CSP frame-ancestors موجودة.'),
      L('Another site can put your page in a frame and trick a visitor into clicking your buttons.', 'موقع آخر يستطيع وضع صفحتك داخل إطار وخداع الزائر للضغط على أزرارك.'),
      L('This is clickjacking: your page, someone else\'s overlay, the visitor\'s click.', 'هذا هو اختطاف النقر: صفحتك، وطبقة فوقها من غيرك، ونقرة الزائر.'),
      L('Add X-Frame-Options: SAMEORIGIN, or CSP frame-ancestors \'self\'.', 'أضف X-Frame-Options: SAMEORIGIN أو CSP frame-ancestors \'self\'.')));
  }

  if (!h['x-content-type-options']) {
    out.push(F('sec.nosniff', 'security', 'low', 'measured',
      L('No X-Content-Type-Options', 'لا توجد ترويسة X-Content-Type-Options'),
      L('x-content-type-options is missing.', 'ترويسة x-content-type-options غير موجودة.'),
      L('A browser may guess a file\'s type and execute an uploaded image as a script.', 'قد يخمّن المتصفح نوع الملف وينفّذ صورة مرفوعة كسكربت.'),
      L('MIME sniffing is how an innocent upload becomes an attack.', 'تخمين نوع الملف هو ما يحوّل ملفًا بريئًا إلى هجوم.'),
      L('Add: X-Content-Type-Options: nosniff', 'أضف: X-Content-Type-Options: nosniff')));
  }

  if (!h['referrer-policy']) {
    out.push(F('sec.referrer', 'security', 'low', 'measured',
      L('No Referrer-Policy', 'لا توجد سياسة المُحيل'),
      L('referrer-policy is missing.', 'ترويسة referrer-policy غير موجودة.'),
      L('Full URLs, sometimes with tokens in them, are sent to every third party the page loads.', 'روابط كاملة، وأحيانًا تحتوي رموزًا، تُرسل لكل طرف ثالث تحمّله الصفحة.'),
      L('The Referer header leaks where your visitor came from and what they were reading.', 'ترويسة Referer تكشف من أين جاء الزائر وماذا كان يقرأ.'),
      L('Add: Referrer-Policy: strict-origin-when-cross-origin', 'أضف: Referrer-Policy: strict-origin-when-cross-origin')));
  }

  const cookies = [].concat(h['set-cookie'] || []);
  const weakCookies = cookies.filter(c => !/;\s*secure/i.test(c) || !/;\s*httponly/i.test(c));
  if (cookies.length && weakCookies.length) {
    out.push(F('sec.cookie_flags', 'security', 'high', 'measured',
      L(weakCookies.length + ' cookie(s) without Secure or HttpOnly', weakCookies.length + ' كوكي بدون Secure أو HttpOnly'),
      L(weakCookies.slice(0, 3).map(c => String(c).split(';')[0].split('=')[0] + ': ' + (/(;\s*secure)/i.test(c) ? '' : 'no Secure ') + (/(;\s*httponly)/i.test(c) ? '' : 'no HttpOnly')).join(', '), weakCookies.slice(0, 3).map(c => String(c).split(';')[0].split('=')[0] + ': ' + (/(;\s*secure)/i.test(c) ? '' : 'بدون Secure ') + (/(;\s*httponly)/i.test(c) ? '' : 'بدون HttpOnly')).join('، ')),
      L('A cookie without Secure can travel over http; without HttpOnly it can be read by any script on the page.', 'كوكي بدون Secure قد ينتقل عبر http، وبدون HttpOnly يستطيع أي سكربت في الصفحة قراءته.'),
      L('Session cookies are the keys to a logged-in account. These flags are what stops them being stolen.', 'كوكيز الجلسة هي مفاتيح الحساب المسجّل، وهذه الخصائص هي ما يمنع سرقتها.'),
      L('Set Secure, HttpOnly and SameSite=Lax (or Strict) on every session cookie.', 'اضبط Secure و HttpOnly و SameSite=Lax (أو Strict) على كل كوكي جلسة.')));
  }

  const tls = ctx.page.tls;
  if (tls) {
    const daysLeft = Math.round((new Date(tls.validTo).getTime() - Date.now()) / 86400000);
    if (daysLeft < 14) {
      out.push(F('sec.tls_expiry', 'security', 'critical', 'measured',
        L('Certificate expires in ' + daysLeft + ' day(s)', 'الشهادة تنتهي بعد ' + daysLeft + ' يوم'),
        L('Valid to ' + tls.validTo + ' (' + (tls.issuer && tls.issuer.O || 'unknown issuer') + ').', 'صالحة حتى ' + tls.validTo + ' (' + (tls.issuer && tls.issuer.O || 'جهة غير معروفة') + ').'),
        L('When it expires every visitor sees a full-page security warning and the site becomes unusable.', 'عند انتهائها يرى كل زائر تحذيرًا أمنيًا كامل الصفحة ويصبح الموقع غير قابل للاستخدام.'),
        L('Expiry is a date, not an opinion. Auto-renewal failing quietly is the usual cause.', 'الانتهاء تاريخ وليس رأيًا، والسبب المعتاد فشل التجديد التلقائي بصمت.'),
        L('Renew now and turn on auto-renewal with your host.', 'جدّد الآن وفعّل التجديد التلقائي لدى الاستضافة.')));
    }
    const proto = tls.protocol || '';
    if (/TLSv1(\.[01])?$/.test(proto)) {
      out.push(F('sec.tls_version', 'security', 'high', 'measured',
        L('TLS version ' + proto + ' is outdated', 'إصدار TLS ' + proto + ' قديم'),
        L('The connection negotiated ' + proto + ' with ' + (tls.cipher || 'unknown cipher') + '.', 'الاتصال تفاوض على ' + proto + ' مع ' + (tls.cipher || 'تشفير غير معروف') + '.'),
        L('Old TLS versions have known weaknesses and are refused by modern compliance rules.', 'إصدارات TLS القديمة فيها نقاط ضعف معروفة وترفضها قواعد الامتثال الحديثة.'),
        L('TLS 1.0 and 1.1 are deprecated by every major browser and by PCI.', 'TLS 1.0 و 1.1 مهجوران من كل المتصفحات الكبرى ومن معيار PCI.'),
        L('Disable TLS 1.0 and 1.1 in the server or CDN configuration and keep TLS 1.2 and 1.3.', 'أوقف TLS 1.0 و 1.1 في إعدادات الخادم أو الشبكة وأبقِ TLS 1.2 و 1.3.')));
    }
  }

  const mixed = mixedContent(ctx.doc);
  if (mixed.length) {
    out.push(F('sec.mixed_content', 'security', 'high', 'inferred',
      L(mixed.length + ' insecure asset(s) on an HTTPS page', mixed.length + ' أصل غير آمن في صفحة HTTPS'),
      L(mixed.slice(0, 4).map(shortUrl).join(', '), mixed.slice(0, 4).map(shortUrl).join('، ')),
      L('Browsers block or warn on these, so an image, script or stylesheet may silently fail.', 'المتصفحات تحجبها أو تحذر منها، فقد تفشل صورة أو سكربت أو أنماط بصمت.'),
      L('Mixed content breaks the "secure" promise of the page and the padlock.', 'المحتوى المختلط ينقض وعد الأمان الذي يمثله القفل في العنوان.'),
      L('Change those URLs to https or host the files yourself.', 'غيّر هذه الروابط إلى https أو استضف الملفات بنفسك.')));
  }

  const banner = [h['server'], h['x-powered-by']].filter(Boolean).join(' / ');
  if (banner && /\d/.test(banner)) {
    out.push(F('sec.server_banner', 'security', 'low', 'measured',
      L('Server details are published', 'تفاصيل الخادم منشورة'),
      L('Response headers: ' + banner, 'ترويسات الرد: ' + banner),
      L('An attacker knows which software version to look up exploits for.', 'المهاجم يعرف أي إصدار برمجي يبحث له عن ثغرات.'),
      L('Version banners are a small leak, not a vulnerability. Together with an old version they become a map.', 'بصمة الإصدار تسريب صغير وليست ثغرة، لكنها مع إصدار قديم تصبح خريطة.'),
      L('Hide the version: ServerTokens Prod (Apache) or server_tokens off (nginx), and remove X-Powered-By.', 'أخفِ الإصدار: ServerTokens Prod في Apache أو server_tokens off في nginx، واحذف X-Powered-By.')));
  }

  const httpForms = ctx.doc.forms.filter(f => /action\s*=\s*["']http:\/\//i.test(f.action || ''));
  if (httpForms.length && isHttps) {
    out.push(F('sec.form_http', 'security', 'high', 'inferred',
      L(httpForms.length + ' form(s) submit over http', httpForms.length + ' نموذج يُرسل عبر http'),
      L('A form action points at a plain http address on an https page.', 'أحد النماذج يشير إلى عنوان http على صفحة https.'),
      L('What the visitor types is sent unencrypted and browsers warn before submitting.', 'ما يكتبه الزائر يُرسل غير مشفّر والمتصفح يحذر قبل الإرسال.'),
      L('A contact or login form over http is the worst place to lose encryption.', 'نموذج تواصل أو دخول عبر http هو أسوأ مكان لتفقد فيه التشفير.'),
      L('Point the form action at the https version of the same endpoint.', 'وجّه النموذج إلى نسخة https من نفس العنوان.')));
  }

  return out;
}

/* ------------------------------------------------------------------ links */
function linkChecks(ctx) {
  const out = [];
  const anchors = ctx.doc.anchors || [];
  const internal = anchors.filter(a => a.abs && sameHost(a.abs, ctx.page.finalUrl));
  const external = anchors.filter(a => a.abs && !sameHost(a.abs, ctx.page.finalUrl));
  const probes = ctx.linkProbes || [];

  const httpBroken = probes.filter(p => p.status >= 400);
  const unreachable = probes.filter(p => p.status === 0);
  if (httpBroken.length) {
    out.push(F('links.broken', 'links', httpBroken.length > 2 ? 'critical' : 'high', 'measured',
      L(httpBroken.length + ' link(s) return an error page', httpBroken.length + ' رابط يعيد صفحة خطأ'),
      L(httpBroken.slice(0, 6).map(p => p.url.replace(/^https?:\/\//, '').slice(0, 60) + ' -> HTTP ' + p.status).join('; '), httpBroken.slice(0, 6).map(p => p.url.replace(/^https?:\/\//, '').slice(0, 60) + ' -> HTTP ' + p.status).join('؛ ')),
      L('A visitor who clicks these gets an error page instead of your content.', 'الزائر الذي يضغط عليها يرى صفحة خطأ بدلًا من المحتوى.'),
      L('Each one is a dead end on the path to a sale, and search engines treat dead links as a quality signal.', 'كل واحدة طريق مسدود نحو البيع، ومحركات البحث تعتبر الروابط الميتة إشارة جودة.'),
      L('Fix or remove each one; for pages that moved, add a 301 redirect to the new address.', 'أصلح كل رابط أو احذفه، وللصفحات المنقولة أضف تحويل 301 إلى العنوان الجديد.')));
  }
  if (unreachable.length) {
    out.push(F('links.unreachable', 'links', 'medium', 'measured',
      L(unreachable.length + ' link(s) did not answer our request', unreachable.length + ' رابط لم يجب على طلبنا'),
      L(unreachable.slice(0, 5).map(p => p.url.replace(/^https?:\/\//, '').slice(0, 55) + ' -> ' + (p.error || 'no response')).join('; ') + '. This is our request failing, which may be the site blocking automated clients rather than a dead link.', unreachable.slice(0, 5).map(p => p.url.replace(/^https?:\/\//, '').slice(0, 55) + ' -> ' + (p.error || 'لا استجابة')).join('؛ ') + '. هذا فشل طلبنا، وقد يكون الموقع يحجب العملاء الآليين وليس رابطًا ميتًا.'),
      L('Possibly a dead link, possibly a site that blocks scanners. A visitor may still reach it.', 'قد يكون رابطًا ميتًا وقد يكون الموقع يحجب الفاحصات، وقد يصل إليه الزائر بلا مشكلة.'),
      L('A timeout or refused connection from our scanner is not proof that the link is broken for a real visitor.', 'انتهاء المهلة أو رفض الاتصال من فاحصتنا ليس دليلًا على أن الرابط معطّل للزائر الحقيقي.'),
      L('Open each one in a browser before changing anything.', 'افتح كل واحد منها في متصفح قبل تغيير أي شيء.')));
  }

  out.push(F('links.summary', 'links', 'info', 'measured',
    L(internal.length + ' internal and ' + external.length + ' external links', internal.length + ' رابط داخلي و' + external.length + ' خارجي'),
    L(probes.length + ' links were actually requested during this scan, ' + (httpBroken.length + unreachable.length) + ' failed.', 'تم طلب ' + probes.length + ' رابطًا فعليًا أثناء الفحص، فشل منها ' + (httpBroken.length + unreachable.length) + '.'),
    L('Sample only: a full crawl of every link is not part of this scan.', 'عينة فقط: الزحف الكامل على كل رابط ليس جزءًا من هذا الفحص.'),
    L('Checking every link on a large site needs a crawler and minutes of work. This scan samples the most important ones.', 'فحص كل رابط في موقع كبير يحتاج زاحفًا ودقائق من العمل، وهذا الفحص يعاين أهمها.'),
    L('Run a full crawl before launch if the site has many pages.', 'شغّل زحفًا كاملًا قبل الإطلاق إن كان الموقع يحتوي صفحات كثيرة.')));

  const empty = anchors.filter(a => !a.text && !a.hasImg && !a.ariaLabel);
  if (empty.length) {
    out.push(F('links.empty_text', 'ux', 'medium', 'inferred',
      L(empty.length + ' link(s) with no readable text', empty.length + ' رابط بدون نص مقروء'),
      L(empty.slice(0, 4).map(a => a.href.slice(0, 50)).join(', '), empty.slice(0, 4).map(a => a.href.slice(0, 50)).join('، ')),
      L('A screen reader announces "link" and nothing else, and Google learns nothing about the target.', 'قارئ الشاشة يعلن "رابط" بلا أي وصف، وجوجل لا يتعلم شيئًا عن الهدف.'),
      L('Link text is both an accessibility label and a ranking signal.', 'نص الرابط هو وسم وصول وإشارة ترتيب في الوقت نفسه.'),
      L('Add visible text, or aria-label for icon-only links.', 'أضف نصًا ظاهرًا أو aria-label للروابط الأيقونية.')));
  }

  const jsHref = anchors.filter(a => /^javascript:/i.test(a.href));
  if (jsHref.length > 2) {
    out.push(F('links.javascript_href', 'links', 'low', 'inferred',
      L(jsHref.length + ' javascript: links', jsHref.length + ' رابط javascript:'),
      L('Links such as "' + jsHref[0].href.slice(0, 40) + '" are not real addresses.', 'روابط مثل "' + jsHref[0].href.slice(0, 40) + '" ليست عناوين حقيقية.'),
      L('They cannot be opened in a new tab, shared or crawled.', 'لا يمكن فتحها في تبويب جديد ولا مشاركتها ولا زحفها.'),
      L('If it is navigation, it needs a URL. A button that only runs script is not a link.', 'إن كان تنقلًا فهو يحتاج عنوانًا، والزر الذي ينفّذ سكربتًا فقط ليس رابطًا.'),
      L('Replace with real hrefs and use buttons for actions.', 'استبدلها بعناوين حقيقية واستخدم الأزرار للأفعال.')));
  }

  const blank = anchors.filter(a => String(a.target).toLowerCase() === '_blank' && !/noopener|noreferrer/i.test(String(a.rel)));
  if (blank.length) {
    out.push(F('links.target_blank', 'security', 'low', 'inferred',
      L(blank.length + ' new-tab link(s) without rel=noopener', blank.length + ' رابط بتبويب جديد بدون rel=noopener'),
      L('target="_blank" without rel="noopener" on ' + blank.length + ' links.', 'target="_blank" بدون rel="noopener" في ' + blank.length + ' رابط.'),
      L('The opened page can reach back into your page through window.opener.', 'الصفحة المفتوحة تستطيع الوصول إلى صفحتك عبر window.opener.'),
      L('Modern browsers block most of this, but older ones do not.', 'المتصفحات الحديثة تمنع أغلب ذلك، والقديمة لا.'),
      L('Add rel="noopener" (or noreferrer) to every external link that opens a new tab.', 'أضف rel="noopener" (أو noreferrer) لكل رابط خارجي يفتح تبويبًا جديدًا.')));
  }

  return out;
}

/* ------------------------------------------------------------------ UX + accessibility */
function uxChecks(ctx) {
  const out = [];
  const doc = ctx.doc;
  const vp = String(doc.meta.viewport || '');

  if (/user-scalable\s*=\s*no/i.test(vp) || (function () { const m = vp.match(/maximum-scale\s*=\s*([\d.]+)/i); return m && parseFloat(m[1]) < 2; })()) {
    out.push(F('ux.no_zoom', 'ux', 'high', 'measured',
      L('Pinch zoom is blocked', 'التكبير باللمس محجوب'),
      L('Viewport: "' + vp + '"', 'منفذ العرض: "' + vp + '"'),
      L('A visitor with weak eyesight cannot zoom in to read.', 'الزائر ضعيف البصر لا يستطيع التكبير للقراءة.'),
      L('Blocking zoom is an accessibility failure, not a design preference.', 'منع التكبير مخالفة وصول وليس تفضيلًا تصميميًا.'),
      L('Remove user-scalable=no and maximum-scale from the viewport tag.', 'احذف user-scalable=no و maximum-scale من وسم viewport.')));
  }
  if (/width\s*=\s*\d{3,}/i.test(vp)) {
    out.push(F('ux.fixed_viewport', 'ux', 'high', 'measured',
      L('The viewport is pinned to a fixed width', 'منفذ العرض مثبّت على عرض ثابت'),
      L('Viewport: "' + vp + '"', 'منفذ العرض: "' + vp + '"'),
      L('A desktop layout is forced on every phone.', 'تصميم سطح المكتب يُفرض على كل هاتف.'),
      L('A fixed width in the viewport tag overrides responsive CSS.', 'العرض الثابت في وسم viewport يلغي تجاوب CSS.'),
      L('Use width=device-width instead of a number.', 'استخدم width=device-width بدلًا من رقم.')));
  }

  const noAlt = doc.images.filter(i => i.alt === null);
  if (noAlt.length) {
    out.push(F('ux.img_alt', 'ux', 'high', 'inferred',
      L(noAlt.length + ' image(s) without alt text', noAlt.length + ' صورة بدون نص بديل'),
      L(noAlt.length + ' of ' + doc.images.length + ' images have no alt attribute at all.', noAlt.length + ' من ' + doc.images.length + ' صورة بدون خاصية alt إطلاقًا.'),
      L('A blind visitor hears nothing where a product photo is, and image search cannot read it.', 'الزائر الكفيف لا يسمع شيئًا مكان صورة المنتج، وبحث الصور لا يقرأها.'),
      L('Alt text is the only description assistive technology has for an image.', 'النص البديل هو الوصف الوحيد الذي تملكه تقنيات المساعدة للصورة.'),
      L('Describe each meaningful image in a few words; use alt="" only for decoration.', 'اوصف كل صورة مهمة بكلمات قليلة، واستخدم alt="" للزخرفة فقط.')));
  }

  const noDim = doc.images.filter(i => !i.width || !i.height);
  if (noDim.length > 2) {
    out.push(F('ux.img_dimensions', 'ux', 'medium', 'inferred',
      L(noDim.length + ' image(s) without width and height', noDim.length + ' صورة بدون عرض وارتفاع'),
      L(noDim.length + ' images declare no dimensions, so the browser cannot reserve space.', noDim.length + ' صورة لا تحدد أبعادًا، فالمتصفح لا يحجز مساحة.'),
      L('The layout jumps while images load, and people tap the wrong thing.', 'التصميم يقفز أثناء تحميل الصور، ويضغط الزائر على الشيء الخطأ.'),
      L('Missing dimensions are the main cause of layout shift on image-heavy pages.', 'غياب الأبعاد هو السبب الرئيسي لاهتزاز التصميم في الصفحات المليئة بالصور.'),
      L('Add width and height attributes matching the image ratio, then size it with CSS.', 'أضف width و height بنسبة الصورة ثم تحكم بالمقاس عبر CSS.')));
  }

  const fields = doc.forms.reduce((a, f) => a.concat(f.fields), []);
  const unlabelled = fields.filter(f => !f.labelled);
  if (unlabelled.length) {
    out.push(F('ux.form_labels', 'ux', 'high', 'inferred',
      L(unlabelled.length + ' form field(s) without a label', unlabelled.length + ' حقل نموذج بدون عنوان'),
      L(unlabelled.length + ' of ' + fields.length + ' fields have no label, aria-label or aria-labelledby.', unlabelled.length + ' من ' + fields.length + ' حقلًا بدون label أو aria-label.'),
      L('A screen reader says "edit text" and the visitor does not know what to type.', 'قارئ الشاشة يقول "حقل نص" ولا يعرف الزائر ماذا يكتب.'),
      L('A label is the question. Without it the field is only a box.', 'العنوان هو السؤال، وبدونه الحقل مجرد صندوق.'),
      L('Give every field a <label for="id"> or an aria-label.', 'أعطِ كل حقل <label for="id"> أو aria-label.')));
  }

  const hasMain = doc.landmarks.main || doc.landmarks.roleMain;
  if (!hasMain) {
    out.push(F('ux.main_landmark', 'ux', 'medium', 'inferred',
      L('No main content landmark', 'لا توجد منطقة محتوى رئيسية'),
      L('No <main> element or role="main" was found.', 'لم يُعثر على <main> أو role="main".'),
      L('Keyboard and screen reader users cannot skip the menu and jump to the content.', 'مستخدمو لوحة المفاتيح وقارئ الشاشة لا يستطيعون تجاوز القائمة والوصول للمحتوى.'),
      L('Landmarks are the page skeleton that assistive technology navigates by.', 'المناطق هي هيكل الصفحة الذي تتنقل به تقنيات المساعدة.'),
      L('Wrap the main content in <main> and use header, nav and footer for the rest.', 'ضع المحتوى الرئيسي داخل <main> واستخدم header و nav و footer للباقي.')));
  }

  const inlineStyles = ctx.html || '';
  const tiny = (inlineStyles.match(/font-size\s*:\s*(?:[0-9]|1[01])(?:\.\d+)?px/gi) || []).length;
  if (tiny > 0) {
    out.push(F('ux.tiny_font', 'ux', 'low', 'inferred',
      L(tiny + ' inline font size(s) under 12px', tiny + ' حجم خط مضمّن أقل من 12 بكسل'),
      L('Found ' + tiny + ' inline styles setting font-size below 12px.', 'وُجد ' + tiny + ' نمطًا مضمّنًا يحدد حجم خط أقل من 12 بكسل.'),
      L('Small text is unreadable on a phone in daylight.', 'النص الصغير غير مقروء على الهاتف في ضوء النهار.'),
      L('Inline font sizes bypass the stylesheet and are the usual source of unreadable captions.', 'أحجام الخط المضمّنة تتجاوز ملف الأنماط وهي المصدر المعتاد للنصوص غير المقروءة.'),
      L('Move sizing into CSS and keep body text at 16px on phones.', 'انقل الأحجام إلى CSS وأبقِ نص المتن 16 بكسل على الهاتف.')));
  }

  return out;
}

/* ------------------------------------------------------------------ what we could not check */
function notTestedChecks(ctx) {
  const out = [
    F('nt.js', 'ux', 'info', 'not-tested',
      L('JavaScript-rendered content was not measured', 'لم يُقس المحتوى الذي يبنيه JavaScript'),
      L('This scan reads the HTML the server returned. It does not run a browser.', 'هذا الفحص يقرأ HTML الذي أعاده الخادم ولا يشغّل متصفحًا.'),
      L('A page that builds its content in the browser may look emptier here than it does to a visitor.', 'صفحة تبني محتواها في المتصفح قد تبدو هنا أفقر مما يراها الزائر.'),
      L('Measuring a rendered page needs a headless browser on the server, which this free setup does not include yet.', 'قياس صفحة مرسومة يحتاج متصفحًا بلا واجهة على الخادم، وهذا الإعداد المجاني لا يشمله بعد.'),
      L('Nothing to fix on your side: this is a limit of the tool, and it is stated here on purpose.', 'لا شيء لإصلاحه من جانبك: هذا حدّ في الأداة، ومذكور هنا عن قصد.')),
    F('nt.cwv', 'performance', 'info', 'not-tested',
      L('Real visitor speed (LCP, CLS, INP) was not measured', 'لم تُقس سرعة الزوار الحقيقية (LCP و CLS و INP)'),
      L('Those metrics need field data from real browsers, which only a service like Google CrUX has.', 'هذه المؤشرات تحتاج بيانات ميدانية من متصفحات حقيقية، وهي متاحة فقط عبر خدمة مثل Google CrUX.'),
      L('The timings here are from one server on one network, not from your visitors.', 'الأزمنة هنا من خادم واحد على شبكة واحدة، وليست من زوارك.'),
      L('A server-side scan measures the server, the connection and the HTML. It cannot see how the page behaves while scrolling.', 'الفحص من جهة الخادم يقيس الخادم والاتصال و HTML، ولا يرى كيف تتصرف الصفحة أثناء التمرير.'),
      L('Use Search Console (free, your own account) for real visitor metrics.', 'استخدم Search Console (مجاني، بحسابك) لمؤشرات الزوار الحقيقية.')),
    F('nt.a11y', 'ux', 'info', 'not-tested',
      L('Colour contrast, tap target size and screen reader behaviour were not checked', 'لم يُفحص تباين الألوان ولا أحجام أهداف اللمس ولا سلوك قارئ الشاشة'),
      L('These need a rendered page and, for contrast, the computed styles behind every text node.', 'هذه تحتاج صفحة مرسومة، وللتباين تحتاج الأنماط المحسوبة لكل نص.'),
      L('The accessibility findings in this report are the ones readable from the HTML alone.', 'ملاحظات الوصول في هذا التقرير هي ما يمكن قراءته من HTML وحده.'),
      L('Automated tools in general catch about a third of real accessibility problems.', 'الأدوات الآلية تكتشف نحو ثلث مشاكل الوصول الحقيقية.'),
      L('Run a keyboard pass and one screen reader pass on the main flow.', 'قم بجولة بلوحة المفاتيح وجولة بقارئ شاشة على المسار الرئيسي.')),
    F('nt.auth', 'security', 'info', 'not-tested',
      L('Anything behind a login was not tested', 'لم يُفحص أي شيء خلف تسجيل الدخول'),
      L('Only publicly reachable pages are scanned, with no cookies or credentials.', 'تُفحص الصفحات العامة فقط، بدون كوكيز أو بيانات دخول.'),
      L('Member areas, dashboards and checkout flows are outside this scan.', 'مناطق الأعضاء ولوحات التحكم ومسارات الشراء خارج هذا الفحص.'),
      L('Scanning authenticated areas would require an account and permission, which a public scanner must not assume.', 'فحص المناطق المحمية يحتاج حسابًا وإذنًا، ولا يجوز لفاحص عام أن يفترضهما.'),
      L('Check those flows by hand, or scan a staging copy.', 'افحص هذه المسارات يدويًا أو افحص نسخة تجريبية.'))
  ];

  // A check that could not complete is a gap in this scan, never a finding about the site.
  // An https page whose certificate we failed to read gets said out loud here, so the
  // report can never read as "no certificate" when the truth is "we did not get to look".
  const pageIsHttps = String(ctx.page.finalUrl || '').toLowerCase().startsWith('https://');
  const tls = ctx.page.tls;
  if (pageIsHttps && (!tls || !tls.validTo)) {
    out.push(F('nt.tls', 'security', 'info', 'not-tested',
      L('The certificate was not read on this scan', 'لم تُقرأ الشهادة في هذا الفحص'),
      L('The page was served over HTTPS (' + ctx.page.finalUrl + '), so a certificate is in use. Reading its details did not complete on this connection, so its expiry date and issuer are unknown here.',
        'الصفحة تُقدَّم عبر HTTPS (' + ctx.page.finalUrl + ')، أي أن هناك شهادة مستخدمة. قراءة تفاصيلها لم تكتمل على هذا الاتصال، لذا تاريخ انتهائها وجهة إصدارها غير معروفين هنا.'),
      L('Nothing is claimed about the certificate: not that it is missing, not that it is valid. The gap is this tool\'s, not the site\'s.',
        'لا يوجد ادعاء عن الشهادة: لا بأنها غائبة ولا بأنها سليمة. النقص في الأداة وليس في الموقع.'),
      L('A check that cannot finish must not be printed as a fact about the site, so it is listed here as not tested instead.',
        'الفحص الذي لا يكتمل لا يجوز طباعته كحقيقة عن الموقع، ولذلك يُذكر هنا كغير مفحوص.'),
      L('Nothing to fix on your side. Scan again in a moment; if it repeats, open the site in a browser and read the certificate there.',
        'لا شيء لإصلاحه من جانبك. أعد الفحص بعد قليل، وإذا تكرر فافتح الموقع في متصفح واقرأ الشهادة هناك.')));
  }

  return out;
}

function sameHost(a, b) {
  try { return new URL(a).hostname === new URL(b).hostname; } catch (e) { return false; }
}

module.exports = { securityChecks, linkChecks, uxChecks, notTestedChecks };
