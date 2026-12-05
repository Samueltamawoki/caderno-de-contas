// Planejamento puro de datas de recorrência — usado no navegador e em testes.
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api; else root.Recurrence = api;
})(typeof self !== 'undefined' ? self : globalThis, function () {
  'use strict';

  function ymToMonths(ym) {
    const [y, m] = String(ym).split('-').map(Number);
    return y * 12 + (m - 1);
  }

  function monthsToYm(idx) {
    const y = Math.floor(idx / 12);
    const m = (idx % 12) + 1;
    return `${String(y).padStart(4, '0')}-${String(m).padStart(2, '0')}`;
  }

  function clampDate(ym, day) {
    const [y, m] = ym.split('-').map(Number);
    const maxDay = new Date(Date.UTC(y, m, 0)).getUTCDate();
    const d = Math.min(Number(day) || 1, maxDay);
    return `${ym}-${String(d).padStart(2, '0')}`;
  }

  function planMonths(rule, targetYm) {
    if (!rule || rule.status === 'paused' || rule.status === 'cancelled') return [];
    const startIdx = ymToMonths(rule.startDate.slice(0, 7));
    const targetIdx = ymToMonths(targetYm);
    if (targetIdx < startIdx) return [];

    const maxIdx = rule.totalMonths ? startIdx + rule.totalMonths - 1 : targetIdx;
    const endIdx = Math.min(targetIdx, maxIdx);
    const afterIdx = rule.generatedThru ? ymToMonths(rule.generatedThru) + 1 : startIdx;

    const out = [];
    for (let idx = afterIdx; idx <= endIdx; idx++) {
      const ym = monthsToYm(idx);
      out.push({
        index: idx - startIdx,
        ym,
        date: clampDate(ym, rule.dayOfMonth),
      });
    }
    return out;
  }

  return { planMonths, clampDate };
});