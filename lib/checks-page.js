'use strict';
/**
 * checks.js - every finding the scanner can produce, in both languages.
 *
 * Each finding says: what we saw (evidence), why it matters (impact), what it means in
 * plain words (explanation), and what to do (fix). `basis` is one of:
 *   measured  - read from a real HTTP response, certificate or DNS answer during this scan
 *   inferred  - derived from the markup, not observed in a browser
 *   not-tested- explicitly outside what this scan can see
 * Severity drives the score. Nothing here is generated from a template library or a
 * benchmark: every text refers to the actual page that was scanned.
 */
const { mixedContent } = require('./parse');

const WEIGHTS = { critical: 10, high: 6, medium: 3, low: 1, info: 0 };

function F(id, category, severity, basis, title, evidence, impact, explanation, fix) {
  return {
    id, category, severity, basis,
    weight: WEIGHTS[severity] === undefined ? 0 : WEIGHTS[severity],
    title, evidence, impact, explanation, fix
  };
}
const L = (en, ar) => ({ en, ar });

/* ------------------------------------------------------------------ performance */
function performanceChecks(ctx) {
  const out = [];
  const t = ctx.page.timings || {};
  const h = ctx.page.headers || {};

  const ttfb = t.ttfbMs;
  if (ttfb !== null && ttfb !== undefined) {
    const bad = ttfb > 1800, warn = ttfb > 800;
    out.push(F('perf.ttfb', 'performance', bad ? 'high' : warn ? 'medium' : 'info', 'measured',
      L('First byte took ' + ttfb + ' ms', 'أول بايت استغرق ' + ttfb + ' مللي ثانية'),
      L('Measured from our scanner to ' + ctx.report.host + ': ' + ttfb + ' ms until the first byte of HTML arrived, over ' + (ctx.page.httpVersion === '2.0' ? 'HTTP/2' : 'HTTP/' + ctx.page.httpVersion) + '.',
        'قياس من خادم الفحص إلى ' + ctx.report.host + ': ' + ttfb + ' مللي ثانية حتى وصول أول بايت من HTML عبر ' + (ctx.page.httpVersion === '2.0' ? 'HTTP/2' : 'HTTP/' + ctx.page.httpVersion) + '.'),
      L('Every visitor waits this long before anything can appear.', 'كل زائر ينتظر هذه المدة قبل أن يظهر أي شيء.'),
      L('Time to first byte is the server thinking before it answers. A slow TTFB is a hosting, database or caching problem, not a design problem.', 'زمن أول بايت هو وقت تفكير الخادم قبل الرد. بطؤه مشكلة استضافة أو قاعدة بيانات أو تخزين مؤقت، وليس مشكلة تصميم.'),
      L('Move hosting closer to your audience, turn on page caching or a CDN, and profile slow database queries on this page.', 'انقل الاستضافة أقرب لجمهورك، وفعّل التخزين المؤقت أو شبكة توزيع المحتوى، وراجع الاستعلامات البطيئة في هذه الصفحة.')));
  }

  const htmlKb = Math.round((ctx.page.bytes || 0) / 1024);
  out.push(F('perf.html_size', 'performance', htmlKb > 400 ? 'high' : htmlKb > 150 ? 'medium' : 'info', 'measured',
    L('HTML document is ' + htmlKb + ' KB', 'حجم مستند HTML هو ' + htmlKb + ' كيلوبايت'),
    L('The HTML itself arrived at ' + htmlKb + ' KB' + (ctx.page.truncated ? ' (cut off at our 3 MB limit)' : '') + ', before any CSS, JavaScript or image.', 'وصل HTML نفسه بحجم ' + htmlKb + ' كيلوبايت' + (ctx.page.truncated ? ' (قُطع عند حد 3 ميجابايت)' : '') + '، قبل أي CSS أو JavaScript أو صورة.'),
    L('A heavy HTML file delays everything that follows it.', 'ملف HTML ثقيل يؤخر كل ما يأتي بعده.'),
    L('Large HTML usually means content is inlined that should be a separate cached file, or the page is generated with too much markup per item.', 'HTML الضخم يعني عادة محتوى مضمّنًا كان يجب أن يكون ملفًا منفصلًا قابلًا للتخزين المؤقت، أو صفحة تولد ترميزًا زائدًا لكل عنصر.'),
    L('Move repeated markup into templates, lazy-load long lists, and keep the document under about 100 KB.', 'انقل الترميز المكرر إلى قوالب، وحمّل القوائم الطويلة عند الحاجة، وأبقِ المستند تحت 100 كيلوبايت تقريبًا.')));

  const blockingJs = ctx.doc.scripts.filter(s => s.src && s.inHead && !s.async && !s.defer && !s.module);
  if (blockingJs.length) {
    out.push(F('perf.blocking_js', 'performance', blockingJs.length > 3 ? 'high' : 'medium', 'inferred',
      L(blockingJs.length + ' script(s) in the head block rendering', blockingJs.length + ' سكربت في الرأس يعيق العرض'),
      L('Found ' + blockingJs.length + ' external scripts inside <head> with no async or defer: ' + blockingJs.slice(0, 3).map(s => shortUrl(s.src)).join(', ') + '.', 'وُجد ' + blockingJs.length + ' سكربت خارجي داخل head بدون async أو defer: ' + blockingJs.slice(0, 3).map(s => shortUrl(s.src)).join('، ') + '.'),
      L('The browser stops building the page until each one downloads and runs.', 'المتصفح يتوقف عن بناء الصفحة حتى يُحمّل كل واحد منها ويُنفّذ.'),
      L('A synchronous script in the head is executed before any content is drawn. It is the most common cause of a slow first paint on otherwise fast sites.', 'السكربت المتزامن في الرأس يُنفّذ قبل رسم أي محتوى، وهو أكثر أسباب بطء أول رسم شيوعًا في المواقع السريعة أصلًا.'),
      L('Add defer (or async if it does not depend on other scripts) to each of these tags, or move them to the end of body.', 'أضف defer (أو async إن كان لا يعتمد على سكربتات أخرى) لكل وسم، أو انقلها إلى نهاية body.')));
  }

  const headCss = ctx.doc.styles.filter(s => s.href && s.media === 'all');
  if (headCss.length > 2) {
    out.push(F('perf.blocking_css', 'performance', headCss.length > 5 ? 'high' : 'medium', 'inferred',
      L(headCss.length + ' stylesheets load before the page can paint', headCss.length + ' ملف أنماط يُحمَّل قبل الرسم'),
      L(headCss.length + ' render-blocking stylesheets were found in the document.', headCss.length + ' ملف أنماط معيق للعرض في المستند.'),
      L('Each stylesheet is a round trip that holds back the first paint.', 'كل ملف أنماط رحلة ذهاب وعودة تؤخر أول رسم.'),
      L('CSS in the head blocks rendering by design. The problem is the number of files, not CSS itself.', 'أنماط CSS في الرأس تعيق العرض بطبيعتها، والمشكلة في عدد الملفات لا في CSS نفسها.'),
      L('Combine the stylesheets into one file, and inline the small critical part so the page can paint before the rest arrives.', 'اجمع ملفات الأنماط في ملف واحد، وضع الجزء الحرج الصغير داخل الصفحة ليُرسم قبل وصول الباقي.')));
  }

  const enc = String(h['content-encoding'] || '').toLowerCase();
  if (!enc && ctx.page.bytes > 20000) {
    out.push(F('perf.no_compression', 'performance', 'high', 'measured',
      L('HTML is not compressed', 'HTML غير مضغوط'),
      L('The response arrived with no content-encoding header at ' + htmlKb + ' KB.', 'وصل الرد بدون ترويسة ضغط content-encoding بحجم ' + htmlKb + ' كيلوبايت.'),
      L('Compressed text is usually 3 to 5 times smaller, which is pure waiting time saved on mobile.', 'النص المضغوط أصغر عادة 3 إلى 5 مرات، وهو وقت انتظار يُوفَّر مجانًا على الهاتف.'),
      L('HTML, CSS and JavaScript compress extremely well. Sending them raw is the cheapest performance fix that exists.', 'HTML و CSS و JavaScript تُضغط بكفاءة عالية، وإرسالها خامًا هو أرخص إصلاح أداء موجود.'),
      L('Turn on Brotli or gzip in the hosting panel or reverse proxy. Usually one checkbox.', 'فعّل Brotli أو gzip من لوحة الاستضافة أو الوسيط العكسي. غالبًا خيار واحد.')));
  }

  if (ctx.page.httpVersion && ctx.page.httpVersion !== '2.0') {
    out.push(F('perf.http1', 'performance', 'low', 'measured',
      L('Served over HTTP/' + ctx.page.httpVersion, 'يُقدَّم عبر HTTP/' + ctx.page.httpVersion),
      L('The connection negotiated HTTP/' + ctx.page.httpVersion + ' instead of HTTP/2 or HTTP/3.', 'الاتصال تفاوض على HTTP/' + ctx.page.httpVersion + ' بدلًا من HTTP/2 أو HTTP/3.'),
      L('Older protocols cannot load many files in parallel over one connection.', 'البروتوكولات الأقدم لا تستطيع تحميل ملفات كثيرة بالتوازي على اتصال واحد.'),
      L('HTTP/2 multiplexes requests over one connection and is enabled by default on almost every modern host and CDN.', 'HTTP/2 يشغّل الطلبات على اتصال واحد بالتوازي، ومفعّل افتراضيًا في معظم الاستضافات الحديثة.'),
      L('Enable HTTP/2 (and HTTP/3 if offered) in the hosting panel or CDN settings, and make sure TLS is on.', 'فعّل HTTP/2 (و HTTP/3 إن توفّر) من إعدادات الاستضافة أو الشبكة، وتأكد من تشغيل TLS.')));
  }

  if (ctx.page.redirects && ctx.page.redirects.length > 1) {
    out.push(F('perf.redirects', 'performance', ctx.page.redirects.length > 3 ? 'high' : 'medium', 'measured',
      L(ctx.page.redirects.length + ' redirects before the page loads', ctx.page.redirects.length + ' تحويل قبل تحميل الصفحة'),
      L('Chain: ' + ctx.page.redirects.map(r => r.status + ' ' + shortUrl(r.to)).join(' -> '), 'السلسلة: ' + ctx.page.redirects.map(r => r.status + ' ' + shortUrl(r.to)).join(' -> ')),
      L('Every hop is a full round trip before the visitor sees anything.', 'كل خطوة رحلة كاملة قبل أن يرى الزائر أي شيء.'),
      L('Redirect chains usually come from http-to-https rules stacked with www or trailing-slash rules that could be a single hop.', 'سلاسل التحويلات تأتي عادة من قواعد http إلى https متراكبة مع قواعد www أو الشرطة المائلة، ويمكن دمجها في خطوة واحدة.'),
      L('Point every old address straight at the final one, in one hop.', 'وجّه كل عنوان قديم مباشرة إلى العنوان النهائي في خطوة واحدة.')));
  }

  const sub = ctx.resources || { sampled: 0, bytes: 0, failures: 0, heaviest: [] };
  if (sub.sampled > 0) {
    const mb = sub.bytes / (1024 * 1024);
    out.push(F('perf.subresource_weight', 'performance', mb > 3 ? 'high' : mb > 1.5 ? 'medium' : 'info', 'measured',
      L('Sampled assets weigh ' + mb.toFixed(2) + ' MB', 'الأصول المفحوصة تزن ' + mb.toFixed(2) + ' ميجابايت'),
      L(sub.sampled + ' of the page assets were fetched: ' + mb.toFixed(2) + ' MB total' + (sub.slowest.length ? ', heaviest: ' + sub.slowest.map(s => shortUrl(s.url) + ' ' + Math.round(s.bytes / 1024) + ' KB').join(', ') : '') + '.', 'تم جلب ' + sub.sampled + ' من أصول الصفحة: ' + mb.toFixed(2) + ' ميجابايت' + (sub.slowest.length ? '، الأثقل: ' + sub.slowest.map(s => shortUrl(s.url) + ' ' + Math.round(s.bytes / 1024) + ' كيلوبايت').join('، ') : '') + '.'),
      L('Large assets are the main reason a page feels slow on a phone.', 'الأصول الكبيرة هي السبب الرئيسي وراء إحساس المستخدم ببطء الصفحة على الهاتف.'),
      L('This is a sample of up to ' + sub.sampled + ' assets, not every byte on the page. It shows where the weight is, not the total.', 'هذه عينة من ' + sub.sampled + ' أصلًا وليست كل بايتات الصفحة. تُظهر أين يوجد الثقل، لا الإجمالي.'),
      L('Compress images, serve WebP or AVIF, and remove assets that are not used on this page.', 'اضغط الصور، وقدّمها بصيغة WebP أو AVIF، واحذف الأصول غير المستخدمة في هذه الصفحة.')));
  }
  return out;
}

/* ------------------------------------------------------------------ technical SEO */
function seoChecks(ctx) {
  const out = [];
  const doc = ctx.doc;
  const title = doc.title || '';
  const desc = doc.meta.description;

  if (!title) {
    out.push(F('seo.title.missing', 'seo', 'critical', 'measured',
      L('The page has no title tag', 'الصفحة بدون وسم عنوان'),
      L('No <title> element was found in the HTML.', 'لم يُعثر على عنصر <title> في HTML.'),
      L('This is the blue line in Google results and the tab label. Without it the page is effectively invisible in search.', 'هذا هو السطر الأزرق في نتائج جوجل واسم التبويب. بدونه الصفحة غير مرئية فعليًا في البحث.'),
      L('The title is the strongest on-page ranking signal and the first thing a person reads in a search result.', 'العنوان هو أقوى إشارة ترتيب داخل الصفحة وأول ما يقرأه الشخص في نتيجة البحث.'),
      L('Add one title of 30 to 60 characters naming the service, the place and the brand.', 'أضف عنوانًا واحدًا من 30 إلى 60 حرفًا يذكر الخدمة والمكان والعلامة.')));
  } else if (title.length < 15 || title.length > 65) {
    out.push(F('seo.title.length', 'seo', 'medium', 'measured',
      L('Title is ' + title.length + ' characters', 'العنوان ' + title.length + ' حرفًا'),
      L('"' + title + '"', '"' + title + '"'),
      L(title.length > 65 ? 'Google truncates around 60 characters, so the end of this title is cut in results.' : 'A very short title leaves ranking words on the table.', title.length > 65 ? 'جوجل يقطع العنوان عند نحو 60 حرفًا، فنهاية هذا العنوان تُقص في النتائج.' : 'العنوان القصير جدًا يهدر كلمات ترتيب مهمة.'),
      L('Length is not a ranking factor by itself, but it decides whether the words you chose are visible at all.', 'الطول ليس عامل ترتيب بحد ذاته، لكنه يحدد إن كانت كلماتك ستظهر أصلًا.'),
      L('Rewrite to 30-60 characters, front-loading the service and city.', 'أعد كتابته بين 30 و60 حرفًا مع تقديم الخدمة والمدينة.')));
  }

  if (!desc) {
    out.push(F('seo.description.missing', 'seo', 'high', 'measured',
      L('No meta description', 'لا يوجد وصف للصفحة'),
      L('meta[name="description"] is absent.', 'وسم meta[name="description"] غير موجود.'),
      L('Google writes its own snippet, often picking a random paragraph, and the click-through rate drops.', 'جوجل يكتب المقتطف بنفسه غالبًا من فقرة عشوائية، فتنخفض نسبة النقر.'),
      L('The description is your advertisement inside the search result. You do not control it without this tag.', 'الوصف هو إعلانك داخل نتيجة البحث، ولا تتحكم فيه بدون هذا الوسم.'),
      L('Add a 120-160 character sentence saying what the visitor gets and where.', 'أضف جملة من 120 إلى 160 حرفًا تشرح ما سيحصل عليه الزائر وأين.')));
  } else if (desc.length < 50 || desc.length > 165) {
    out.push(F('seo.description.length', 'seo', 'medium', 'measured',
      L('Meta description is ' + desc.length + ' characters', 'وصف الصفحة ' + desc.length + ' حرفًا'),
      L('"' + desc.slice(0, 180) + '"', '"' + desc.slice(0, 180) + '"'),
      L(desc.length > 165 ? 'The end of it is cut in search results.' : 'It is short enough that Google may replace it.', desc.length > 165 ? 'نهايته تُقص في نتائج البحث.' : 'قصير لدرجة قد تجعل جوجل يستبدله.'),
      L('A description outside the usual length is either truncated or ignored.', 'الوصف خارج الطول المعتاد إما يُقص أو يُتجاهل.'),
      L('Aim for 120-160 characters.', 'استهدف 120 إلى 160 حرفًا.')));
  }

  const h1 = doc.headings.filter(h => h.level === 1);
  if (!h1.length) {
    out.push(F('seo.h1.missing', 'seo', 'high', 'inferred',
      L('No H1 heading', 'لا يوجد عنوان H1'),
      L('No <h1> element appears in the HTML.', 'لا يوجد عنصر <h1> في HTML.'),
      L('Neither a visitor nor a crawler gets a one-line answer to "what is this page".', 'لا الزائر ولا الزاحف يحصل على جواب من سطر واحد عن "ما هذه الصفحة".'),
      L('The H1 is the page topic in five words. Missing it usually means the design was built with divs instead of structure.', 'العنوان الرئيسي هو موضوع الصفحة في خمس كلمات. غيابه يعني عادة أن التصميم بُني بعناصر div بدلًا من بنية دلالية.'),
      L('Add exactly one H1 naming the service and the place.', 'أضف عنوان H1 واحدًا يذكر الخدمة والمكان.')));
  } else if (h1.length > 1) {
    out.push(F('seo.h1.multiple', 'seo', 'medium', 'inferred',
      L(h1.length + ' H1 headings', h1.length + ' عناوين H1'),
      L(h1.slice(0, 3).map(h => '"' + h.text.slice(0, 50) + '"').join(', '), h1.slice(0, 3).map(h => '"' + h.text.slice(0, 50) + '"').join('، ')),
      L('Two or more main headings split the topic and confuse the outline.', 'عنوانان رئيسيان أو أكثر يشتتان الموضوع ويشوشان الهيكل.'),
      L('One page, one main idea. Extra H1s usually come from a logo in an H1 plus a real headline.', 'صفحة واحدة، فكرة رئيسية واحدة. العناوين الزائدة تأتي عادة من شعار داخل H1 مع عنوان حقيقي.'),
      L('Keep one H1 and demote the rest to H2.', 'أبقِ H1 واحدًا وحوّل الباقي إلى H2.')));
  }

  const skips = [];
  for (let i = 1; i < doc.headings.length; i++) {
    if (doc.headings[i].level - doc.headings[i - 1].level > 1) skips.push('H' + doc.headings[i - 1].level + '->H' + doc.headings[i].level);
  }
  if (skips.length) {
    out.push(F('seo.heading_order', 'seo', 'low', 'inferred',
      L('Heading levels skip ' + skips.length + ' time(s)', 'مستويات العناوين تقفز ' + skips.length + ' مرة'),
      L('Jumps: ' + skips.slice(0, 4).join(', '), 'القفزات: ' + skips.slice(0, 4).join('، ')),
      L('Screen readers and crawlers read the outline; a jump makes it sound broken.', 'قارئ الشاشة والزاحف يقرآن الهيكل، والقفز يجعله يبدو مكسورًا.'),
      L('Headings are the table of contents of the page. Skipping a level means a section is missing from that table.', 'العناوين هي فهرس الصفحة، وتخطي مستوى يعني قسمًا غائبًا من الفهرس.'),
      L('Number them in order: H1 for the page, H2 for sections, H3 inside them.', 'رتّبها: H1 للصفحة و H2 للأقسام و H3 بداخلها.')));
  }

  const canon = doc.links.filter(l => String(l.rel || '').toLowerCase() === 'canonical');
  if (!canon.length) {
    out.push(F('seo.canonical.missing', 'seo', 'medium', 'measured',
      L('No canonical link', 'لا يوجد رابط canonical'),
      L('No <link rel="canonical"> was found.', 'لم يُعثر على <link rel="canonical">.'),
      L('If the same page opens from several addresses, ranking signals split between them.', 'إن فُتحت نفس الصفحة من عدة عناوين، تتشتت إشارات الترتيب بينها.'),
      L('A canonical tag tells Google which address is the real one.', 'وسم canonical يخبر جوجل أي عنوان هو الصحيح.'),
      L('Add one canonical pointing at the preferred https address of this page.', 'أضف canonical واحدًا يشير إلى العنوان المفضل بـ https لهذه الصفحة.')));
  } else if (canon.length > 1) {
    out.push(F('seo.canonical.multiple', 'seo', 'high', 'measured',
      L(canon.length + ' canonical links', canon.length + ' روابط canonical'),
      L('Found ' + canon.length + ' canonical tags on one page.', canon.length + ' وسم canonical في صفحة واحدة.'),
      L('Google ignores conflicting canonicals, which is worse than having none.', 'جوجل يتجاهل إشارات canonical المتضاربة، وهذا أسوأ من عدم وجودها.'),
      L('Two canonicals usually come from a CMS plugin plus a hand-written tag.', 'وجود اثنين يعني عادة إضافة نظام إدارة محتوى مع وسم مكتوب يدويًا.'),
      L('Keep exactly one, pointing at this page.', 'أبقِ واحدًا فقط يشير إلى هذه الصفحة.')));
  }

  const robots = String(doc.meta.robots || '') + ' ' + String(doc.meta.googlebot || '');
  if (/noindex|none/i.test(robots)) {
    out.push(F('seo.robots_noindex', 'seo', 'critical', 'measured',
      L('The page tells search engines not to index it', 'الصفحة تطلب من محركات البحث عدم أرشفتها'),
      L('meta robots: "' + robots.trim() + '"', 'وسم robots: "' + robots.trim() + '"'),
      L('This page cannot appear in Google at all while that tag is there.', 'هذه الصفحة لا يمكن أن تظهر في جوجل إطلاقًا ما دام الوسم موجودًا.'),
      L('A noindex tag is the most common reason a site "disappeared" from search after a redesign or a staging push.', 'وسم noindex هو أكثر سبب شائع لاختفاء موقع من البحث بعد إعادة تصميم أو نشر نسخة تجريبية.'),
      L('Remove noindex from the meta tag or from the CMS reading-visibility setting.', 'احذف noindex من الوسم أو من إعداد الظهور في نظام إدارة المحتوى.')));
  }

  const lang = (doc.htmlAttrs.lang || '').toString();
  if (!lang) {
    out.push(F('seo.lang.missing', 'seo', 'medium', 'inferred',
      L('The page does not declare its language', 'الصفحة لا تعلن لغتها'),
      L('<html> has no lang attribute.', 'وسم html بدون خاصية lang.'),
      L('Screen readers may read Arabic with an English voice, and Google has to guess.', 'قد يقرأ قارئ الشاشة العربية بصوت إنجليزي، ويضطر جوجل للتخمين.'),
      L('Language is a machine-readable fact, not a design choice. Without it every translation and reading tool guesses.', 'اللغة حقيقة يجب أن يقرأها الجهاز، وبدونها كل أدوات الترجمة والقراءة تخمّن.'),
      L('Add lang="ar" or lang="en" to the html tag.', 'أضف lang="ar" أو lang="en" إلى وسم html.')));
  }

  const vp = doc.meta.viewport;
  if (!vp) {
    out.push(F('seo.viewport.missing', 'seo', 'critical', 'measured',
      L('No mobile viewport tag', 'لا يوجد وسم viewport للهاتف'),
      L('meta[name="viewport"] is absent.', 'وسم meta[name="viewport"] غير موجود.'),
      L('Phones show a shrunken desktop page and the visitor must zoom to read anything.', 'الهاتف يعرض نسخة سطح المكتب مصغّرة ويضطر الزائر للتكبير للقراءة.'),
      L('Without a viewport tag the browser assumes a 980px desktop layout regardless of the screen.', 'بدون وسم viewport يفترض المتصفح تصميم سطح مكتب بعرض 980 بكسل مهما كان حجم الشاشة.'),
      L('Add <meta name="viewport" content="width=device-width, initial-scale=1"> inside head.', 'أضف <meta name="viewport" content="width=device-width, initial-scale=1"> داخل head.')));
  }

  const og = { title: doc.meta['og:title'], image: doc.meta['og:image'], desc: doc.meta['og:description'] };
  if (!og.title || !og.image) {
    out.push(F('seo.og', 'seo', 'low', 'measured',
      L('Link preview tags are incomplete', 'وسوم معاينة الرابط غير مكتملة'),
      L('og:title ' + (og.title ? 'present' : 'missing') + ', og:description ' + (og.desc ? 'present' : 'missing') + ', og:image ' + (og.image ? 'present' : 'missing') + '.', 'og:title ' + (og.title ? 'موجود' : 'مفقود') + '، og:description ' + (og.desc ? 'موجود' : 'مفقود') + '، og:image ' + (og.image ? 'موجود' : 'مفقود') + '.'),
      L('Shared on WhatsApp or Facebook the page shows a blank or plain link instead of a card.', 'عند المشاركة على واتساب أو فيسبوك تظهر الصفحة كرابط عادي أو فارغ بدلًا من بطاقة.'),
      L('Open Graph tags decide how the link looks when someone sends it to a friend.', 'وسوم Open Graph تحدد شكل الرابط عندما يرسله شخص لصديق.'),
      L('Add og:title, og:description and a 1200x630 og:image.', 'أضف og:title و og:description وصورة og:image بمقاس 1200x630.')));
  }

  if (!doc.ldJson.length) {
    out.push(F('seo.structured_data', 'seo', 'low', 'measured',
      L('No structured data', 'لا توجد بيانات منظمة'),
      L('No JSON-LD blocks were found.', 'لم تُعثر كتل JSON-LD.'),
      L('No rich result (stars, hours, price range) can appear for this page.', 'لا يمكن ظهور نتيجة غنية (نجوم أو مواعيد أو نطاق أسعار) لهذه الصفحة.'),
      L('Structured data is how a business tells Google what it is: name, address, hours, services.', 'البيانات المنظمة هي طريقة تعريف العمل لجوجل: الاسم والعنوان والمواعيد والخدمات.'),
      L('Add LocalBusiness or Organization JSON-LD with name, address, phone and opening hours.', 'أضف JSON-LD من نوع LocalBusiness أو Organization بالاسم والعنوان والهاتف والمواعيد.')));
  }

  if (doc.words < 150) {
    out.push(F('seo.thin_content', 'seo', 'medium', 'inferred',
      L('Only ' + doc.words + ' words of visible text', 'النص الظاهر ' + doc.words + ' كلمة فقط'),
      L('Counted ' + doc.words + ' words outside scripts and styles.', 'تم عدّ ' + doc.words + ' كلمة خارج السكربتات والأنماط.'),
      L('There is almost nothing for a search engine to rank and nothing for a visitor to decide with.', 'لا يوجد ما يرتّبه محرك البحث ولا ما يقرر به الزائر.'),
      L('Thin pages are common on brochure sites built from images. Google has nothing to read.', 'الصفحات الفقيرة شائعة في المواقع المبنية من صور. جوجل لا يجد ما يقرأه.'),
      L('Write a short paragraph per service: what it is, who it is for, where, and how to book.', 'اكتب فقرة قصيرة لكل خدمة: ما هي، ولمن، وأين، وكيف يُحجز.')));
  }

  if (ctx.robots) {
    const r = ctx.robots;
    if (!r.ok) {
      out.push(F('seo.robots_txt.missing', 'seo', 'low', 'measured',
        L('robots.txt returned ' + (r.status || 'no response'), 'ملف robots.txt أعاد ' + (r.status || 'لا استجابة')),
        L('GET /robots.txt -> ' + (r.status || r.error || 'no response'), 'طلب /robots.txt -> ' + (r.status || r.error || 'لا استجابة')),
        L('Crawlers treat a missing robots.txt as "everything allowed", so this is not fatal, but you lose control over crawling.', 'الزواحف تتعامل مع غياب robots.txt كإذن كامل، لذا ليس خطيرًا، لكنك تفقد التحكم في الزحف.'),
        L('robots.txt is where a site declares what may be crawled and where the sitemap is.', 'robots.txt هو مكان إعلان ما يجوز زحفه وموقع خريطة الموقع.'),
        L('Publish a robots.txt that allows crawling and points to the sitemap.', 'انشر robots.txt يسمح بالزحف ويشير إلى خريطة الموقع.')));
    } else if (r.disallowAll) {
      out.push(F('seo.robots_txt.blocks_all', 'seo', 'critical', 'measured',
        L('robots.txt blocks every crawler', 'ملف robots.txt يمنع كل الزواحف'),
        L('A "Disallow: /" rule sits under "User-agent: *".', 'قاعدة "Disallow: /" تحت "User-agent: *".'),
        L('Google will not crawl the site at all, whatever the pages say.', 'جوجل لن يزحف الموقع إطلاقًا، مهما قالت الصفحات.'),
        L('This is the classic accident of a staging robots.txt going live with production.', 'هذا هو الخطأ الكلاسيكي لنشر robots.txt الخاص ببيئة التجربة على الإنتاج.'),
        L('Remove the global Disallow and keep only the paths you really want excluded.', 'احذف المنع العام وأبقِ فقط المسارات التي تريد استثناءها فعلًا.')));
    }
  }

  if (ctx.sitemap) {
    const s = ctx.sitemap;
    if (!s.ok) {
      out.push(F('seo.sitemap.missing', 'seo', 'low', 'measured',
        L('No usable sitemap found', 'لم تُوجد خريطة موقع صالحة'),
        L('Tried ' + s.url + ' -> ' + (s.status || s.error || 'no response'), 'جُرّب ' + s.url + ' -> ' + (s.status || s.error || 'لا استجابة')),
        L('Pages that are not linked from the homepage are harder for Google to discover.', 'الصفحات غير المرتبطة من الصفحة الرئيسية يصعب على جوجل اكتشافها.'),
        L('A sitemap is the list you hand a crawler so it does not have to guess.', 'خريطة الموقع هي القائمة التي تعطيها للزاحف حتى لا يضطر للتخمين.'),
        L('Generate sitemap.xml from the CMS and declare it in robots.txt.', 'ولّد sitemap.xml من نظام إدارة المحتوى وأعلنه في robots.txt.')));
    }
  }

  return out;
}

function shortUrl(u) {
  try {
    const x = new URL(u);
    return x.hostname + (x.pathname.length > 24 ? x.pathname.slice(0, 24) + '…' : x.pathname);
  } catch (e) { return String(u).slice(0, 60); }
}

module.exports = { performanceChecks, seoChecks, F, L, WEIGHTS, shortUrl };
