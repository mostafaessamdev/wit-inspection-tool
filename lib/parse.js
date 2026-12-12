'use strict';
/**
 * parse.js - a tolerant, dependency-free HTML reader.
 * It is not a full parser: it tokenises tags and pulls out what a static audit needs.
 * Anything it cannot read is reported as "not seen", never guessed.
 */
const { URL } = require('url');

function attrs(tag) {
  const out = {};
  const re = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*(?:=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g;
  let m;
  // skip the tag name itself
  const body = tag.replace(/^<\s*\/?\s*[a-zA-Z0-9:-]+/, '');
  while ((m = re.exec(body))) {
    const name = m[1].toLowerCase();
    const val = m[2] !== undefined ? m[2] : m[3] !== undefined ? m[3] : m[4] !== undefined ? m[4] : '';
    out[name] = val === '' ? true : val;
  }
  return out;
}

function stripTags(html) {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/g, "'")
    .replace(/\s+/g, ' ')
    .trim();
}

function parse(html, pageUrl) {
  const base = pageUrl;
  const doc = {
    url: pageUrl,
    doctype: (/^\s*<!doctype\s+([^>]+)>/i.exec(html) || [])[1] || null,
    htmlAttrs: {},
    title: null,
    meta: {},        // name/property -> content (first wins)
    metas: [],       // all meta tags
    links: [],       // all <link>
    scripts: [],     // {src, async, defer, type, inlineBytes, inHead}
    styles: [],      // <link rel=stylesheet> and <style>
    images: [],
    anchors: [],
    headings: [],
    landmarks: {},
    forms: [],
    ldJson: [],
    text: '',
    words: 0,
    htmlBytes: Buffer.byteLength(html, 'utf8'),
    headHtml: ''
  };

  const htmlTag = /<html([^>]*)>/i.exec(html);
  if (htmlTag) doc.htmlAttrs = attrs('<html ' + htmlTag[1] + '>');

  const headMatch = /<head[^>]*>([\s\S]*?)<\/head>/i.exec(html);
  doc.headHtml = headMatch ? headMatch[1] : '';

  const titleMatch = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  if (titleMatch) doc.title = titleMatch[1].replace(/\s+/g, ' ').trim();

  // meta
  const metaRe = /<meta\b[^>]*>/gi;
  let m;
  while ((m = metaRe.exec(html))) {
    const a = attrs(m[0]);
    doc.metas.push(a);
    const key = (a.name || a.property || a['http-equiv'] || '').toLowerCase();
    if (key && a.content !== undefined && doc.meta[key] === undefined) doc.meta[key] = a.content;
  }

  // links
  const linkRe = /<link\b[^>]*>/gi;
  while ((m = linkRe.exec(html))) {
    const a = attrs(m[0]);
    if (a.href) a.abs = resolve(a.href, base);
    doc.links.push(a);
    if (a.rel && String(a.rel).toLowerCase().includes('stylesheet')) {
      doc.styles.push({ href: a.abs || a.href, media: a.media || 'all', inHead: doc.headHtml.includes(m[0]) });
    }
  }

  // scripts
  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  while ((m = scriptRe.exec(html))) {
    const a = attrs('<script ' + m[1] + '>');
    const inline = !a.src;
    doc.scripts.push({
      src: a.src ? resolve(a.src, base) : null,
      async: !!a.async, defer: !!a.defer, module: String(a.type || '').toLowerCase() === 'module',
      type: a.type || 'text/javascript',
      inlineBytes: inline ? Buffer.byteLength(m[2] || '', 'utf8') : 0,
      inHead: doc.headHtml.includes(m[0].slice(0, 120)),
      isJsonLd: String(a.type || '').toLowerCase() === 'application/ld+json'
    });
    if (String(a.type || '').toLowerCase() === 'application/ld+json') {
      try {
        const j = JSON.parse(m[2]);
        const arr = Array.isArray(j) ? j : (j['@graph'] || [j]);
        arr.forEach(o => { if (o && o['@type']) doc.ldJson.push(String([].concat(o['@type'])[0])); });
      } catch (e) { doc.ldJson.push('__invalid__'); }
    }
  }

  // style tags
  const styleRe = /<style\b[^>]*>([\s\S]*?)<\/style>/gi;
  while ((m = styleRe.exec(html))) {
    doc.styles.push({ href: null, inlineBytes: Buffer.byteLength(m[1] || '', 'utf8') });
  }

  // images
  const imgRe = /<img\b[^>]*>/gi;
  while ((m = imgRe.exec(html))) {
    const a = attrs(m[0]);
    doc.images.push({
      src: a.src ? resolve(a.src, base) : null,
      alt: a.alt === undefined ? null : String(a.alt),
      width: a.width || null, height: a.height || null,
      loading: a.loading || null, srcset: a.srcset || null
    });
  }

  // anchors
  const aRe = /<a\b([^>]*)>([\s\S]*?)<\/a>/gi;
  while ((m = aRe.exec(html))) {
    const a = attrs('<a ' + m[1] + '>');
    if (!a.href) continue;
    const text = stripTags(m[2] || '');
    doc.anchors.push({
      href: a.href, abs: resolve(a.href, base), text,
      rel: a.rel || '', target: a.target || '',
      hasImg: /<img\b/i.test(m[2] || ''), ariaLabel: a['aria-label'] || null
    });
  }

  // headings
  const hRe = /<h([1-6])\b[^>]*>([\s\S]*?)<\/h\1>/gi;
  while ((m = hRe.exec(html))) {
    doc.headings.push({ level: Number(m[1]), text: stripTags(m[2] || '').slice(0, 120) });
  }

  // landmarks
  ['header', 'nav', 'main', 'footer', 'aside'].forEach(tag => {
    const re = new RegExp('<' + tag + '\\b', 'gi');
    const n = (html.match(re) || []).length;
    if (n) doc.landmarks[tag] = n;
  });
  doc.landmarks.roleMain = (html.match(/role\s*=\s*["']main["']/gi) || []).length;

  // forms
  const formRe = /<form\b[^>]*>([\s\S]*?)<\/form>/gi;
  const labelFor = new Set();
  let lf;
  const labelRe = /<label\b[^>]*for\s*=\s*["']([^"']+)["']/gi;
  while ((lf = labelRe.exec(html))) labelFor.add(lf[1]);
  while ((m = formRe.exec(html))) {
    const inner = m[1];
    const fields = [];
    const fieldRe = /<(input|select|textarea)\b[^>]*>/gi;
    let f;
    while ((f = fieldRe.exec(inner))) {
      const a = attrs(f[0]);
      if (String(a.type || '').toLowerCase() === 'hidden') continue;
      const labelled = !!(a['aria-label'] || a['aria-labelledby'] || labelFor.has(a.id) || /<label\b[^>]*>(?:(?!<\/label>)[\s\S])*$/i.test(inner.slice(0, f.index).split('<label').pop() || ''));
      fields.push({ tag: f[1].toLowerCase(), type: a.type || '', id: a.id || null, name: a.name || null, labelled, placeholder: a.placeholder || null, required: !!a.required });
    }
    doc.forms.push({ action: m[0].slice(0, 200), fields, hasSubmit: /type\s*=\s*["']?submit/i.test(inner) });
  }

  doc.text = stripTags(html);
  doc.words = doc.text ? doc.text.split(/\s+/).filter(Boolean).length : 0;
  return doc;
}

function resolve(href, base) {
  try { return new URL(href, base).href; } catch (e) { return null; }
}

/** Which of these URLs point at http:// from an https page. */
function mixedContent(doc) {
  if (!doc.url.startsWith('https://')) return [];
  const found = [];
  const check = (u) => {
    if (u && typeof u === 'string' && /^http:\/\//i.test(u)) found.push(u);
  };
  doc.images.forEach(i => check(i.src));
  doc.scripts.forEach(s => check(s.src));
  doc.styles.forEach(s => check(s.href));
  doc.anchors.forEach(a => { if (/^http:\/\//i.test(a.abs || '')) return; });
  return Array.from(new Set(found)).slice(0, 10);
}

module.exports = { parse, attrs, stripTags, mixedContent, resolve };
