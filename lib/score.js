'use strict';
/**
 * score.js - the whole scoring model, in one place, on purpose.
 *
 * Each category starts at 100 and loses points for each problem found in it:
 *   critical 10, high 6, medium 3, low 1, info 0.
 * A category never goes below 0. The overall score is 100 minus every deduction.
 * Nothing is normalised against other sites, no curve, no benchmark: the number is
 * exactly the arithmetic shown to the user in the interface.
 */
const { WEIGHTS } = require('./checks-page');

const CATEGORIES = [
  { id: 'performance', label: { en: 'Performance', ar: 'الأداء' } },
  { id: 'seo', label: { en: 'Technical SEO', ar: 'SEO تقني' } },
  { id: 'security', label: { en: 'Security exposure', ar: 'الانكشاف الأمني' } },
  { id: 'links', label: { en: 'Links', ar: 'الروابط' } },
  { id: 'ux', label: { en: 'UX and accessibility', ar: 'تجربة المستخدم والوصول' } }
];

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

function score(findings) {
  const byCategory = {};
  CATEGORIES.forEach(c => { byCategory[c.id] = { id: c.id, label: c.label, penalty: 0, counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, findings: [] }; });

  let totalPenalty = 0;
  findings.forEach(f => {
    const bucket = byCategory[f.category];
    if (!bucket) return;
    bucket.findings.push(f);
    bucket.counts[f.severity] = (bucket.counts[f.severity] || 0) + 1;
    bucket.penalty += f.weight;
    totalPenalty += f.weight;
  });

  const categories = {};
  CATEGORIES.forEach(c => {
    const b = byCategory[c.id];
    categories[c.id] = {
      id: c.id,
      label: c.label,
      penalty: b.penalty,
      score: Math.max(0, 100 - b.penalty),
      counts: b.counts,
      findings: b.findings.sort((x, y) => SEVERITY_ORDER[x.severity] - SEVERITY_ORDER[y.severity])
    };
  });

  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  findings.forEach(f => { counts[f.severity] = (counts[f.severity] || 0) + 1; });

  return {
    overall: Math.max(0, 100 - totalPenalty),
    totalPenalty,
    categories,
    counts,
    weights: WEIGHTS,
    formula: {
      en: 'Each category starts at 100. Every problem deducts its weight: critical 10, high 6, medium 3, low 1. Informational notes deduct nothing. The overall score is 100 minus all deductions. No comparison with other sites, no curve.',
      ar: 'كل محور يبدأ من 100. كل مشكلة تخصم وزنها: حرج 10، مرتفع 6، متوسط 3، منخفض 1. الملاحظات المعلوماتية لا تخصم شيئًا. النتيجة الإجمالية 100 ناقص مجموع الخصومات. بدون مقارنة بمواقع أخرى وبدون منحنى.'
    }
  };
}

module.exports = { score, CATEGORIES, SEVERITY_ORDER };
