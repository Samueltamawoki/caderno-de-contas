const { AppError, withTransaction } = require('./common');

const mapRule = (r) => ({
  id: r.id,
  startDate: r.start_date,
  dayOfMonth: r.day_of_month,
  totalMonths: r.total_months,
  generatedThru: r.generated_thru,
  status: r.status || 'active',
  data: r.data,
});

module.exports = function recurringRepo(db) {
  const q = {
    insert: db.prepare(`INSERT INTO recurring_rules (user_id, notebook_id, start_date, day_of_month, total_months, status, data)
                        VALUES (?, ?, ?, ?, ?, 'active', ?)`),
    listAll: db.prepare(`SELECT id, start_date, day_of_month, total_months, generated_thru, status, data
                         FROM recurring_rules WHERE notebook_id = ? ORDER BY id DESC`),
    pending: db.prepare(`SELECT id, start_date, day_of_month, total_months, generated_thru, status, data
                         FROM recurring_rules
                         WHERE notebook_id = ? AND status = 'active' AND (generated_thru IS NULL OR generated_thru < ?)
                         ORDER BY id`),
    byId: db.prepare('SELECT id, notebook_id, start_date, day_of_month, total_months, generated_thru, status FROM recurring_rules WHERE id = ?'),
    setStatus: db.prepare('UPDATE recurring_rules SET status = ? WHERE id = ? AND notebook_id = ?'),
    updateRule: db.prepare('UPDATE recurring_rules SET day_of_month = ?, total_months = ?, data = ? WHERE id = ? AND notebook_id = ?'),
    advance: db.prepare(`UPDATE recurring_rules SET generated_thru = ?
                         WHERE id = ? AND notebook_id = ? AND status = 'active'
                           AND ((generated_thru IS NULL AND ? IS NULL) OR generated_thru = ?)`),
    insTx: db.prepare('INSERT INTO transactions (user_id, notebook_id, date, data) VALUES (?, ?, ?, ?)'),
  };

  return {
    add(notebookId, userId, { startDate, day, totalMonths, data }) {
      return withTransaction(db, () => {
        const r = q.insert.run(userId, notebookId, startDate, day, totalMonths, data);
        return { id: Number(r.lastInsertRowid), startDate, dayOfMonth: day, totalMonths, generatedThru: null, status: 'active', data };
      });
    },
    list(notebookId) {
      return q.listAll.all(notebookId).map(mapRule);
    },
    pending(notebookId, ym) {
      return q.pending.all(notebookId, ym).map(mapRule);
    },
    setStatus(ruleId, notebookId, status) {
      return withTransaction(db, () => {
        const r = q.setStatus.run(status, ruleId, notebookId);
        return r.changes > 0;
      });
    },
    update(ruleId, notebookId, { dayOfMonth, totalMonths, data }) {
      return withTransaction(db, () => {
        const cur = q.byId.get(ruleId);
        if (!cur || cur.notebook_id !== notebookId) return false;
        const nextDay = dayOfMonth ?? cur.day_of_month;
        const nextTotal = totalMonths === undefined ? cur.total_months : totalMonths;
        const r = q.updateRule.run(nextDay, nextTotal, data, ruleId, notebookId);
        return r.changes > 0;
      });
    },
    applyMaterialization(notebookId, userId, items) {
      return withTransaction(db, () => {
        let created = 0, skipped = 0;
        for (const it of items) {
          const rule = q.byId.get(it.ruleId);
          if (!rule || rule.notebook_id !== notebookId) throw new AppError(404, 'Regra recorrente não encontrada.');
          if (rule.status !== 'active') { skipped++; continue; }
          const startYm = rule.start_date.slice(0, 7);
          if (it.newThru < startYm) throw new AppError(400, 'Período fora do início da regra.');
          for (const t of it.transactions) {
            const ym = t.date.slice(0, 7);
            if (ym < startYm || ym > it.newThru) throw new AppError(400, 'Data de lançamento fora do período da regra.');
          }
          const info = q.advance.run(it.newThru, it.ruleId, notebookId, it.expectedThru, it.expectedThru);
          if (info.changes === 0) { skipped++; continue; }
          for (const t of it.transactions) {
            q.insTx.run(userId, notebookId, t.date, t.data);
            created++;
          }
        }
        return { created, skipped };
      });
    },
  };
};