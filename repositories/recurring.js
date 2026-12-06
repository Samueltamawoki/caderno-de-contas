// repositories/recurring.js
const { AppError, withTransaction, execQuery } = require('./common');

const mapRule = (r) => ({
  id: Number(r.id),
  startDate: r.start_date,
  dayOfMonth: Number(r.day_of_month),
  totalMonths: r.total_months == null ? null : Number(r.total_months),
  generatedThru: r.generated_thru ?? null,
  status: r.status || 'active',
  data: r.data,
});

module.exports = function recurringRepo(db) {
  return {
    async add(notebookId, userId, { startDate, day, totalMonths, data }) {
      return withTransaction(db, async (tx) => {
        const r = await execQuery(
          db,
          tx,
          `INSERT INTO recurring_rules (user_id, notebook_id, start_date, day_of_month, total_months, status, data)
           VALUES (?, ?, ?, ?, ?, 'active', ?)`,
          [userId, notebookId, startDate, day, totalMonths, data]
        );
        return {
          id: Number(r.lastInsertRowid),
          startDate,
          dayOfMonth: day,
          totalMonths,
          generatedThru: null,
          status: 'active',
          data,
        };
      });
    },
    async list(notebookId, tx) {
      const res = await execQuery(
        db,
        tx,
        `SELECT id, start_date, day_of_month, total_months, generated_thru, status, data
         FROM recurring_rules WHERE notebook_id = ? ORDER BY id DESC`,
        [notebookId]
      );
      return res.rows.map(mapRule);
    },
    async pending(notebookId, ym, tx) {
      const res = await execQuery(
        db,
        tx,
        `SELECT id, start_date, day_of_month, total_months, generated_thru, status, data
         FROM recurring_rules
         WHERE notebook_id = ? AND status = 'active' AND (generated_thru IS NULL OR generated_thru < ?)
         ORDER BY id`,
        [notebookId, ym]
      );
      return res.rows.map(mapRule);
    },
    async setStatus(ruleId, notebookId, status) {
      return withTransaction(db, async (tx) => {
        const r = await execQuery(
          db,
          tx,
          'UPDATE recurring_rules SET status = ? WHERE id = ? AND notebook_id = ?',
          [status, ruleId, notebookId]
        );
        return Number(r.rowsAffected ?? 0) > 0;
      });
    },
    async update(ruleId, notebookId, { dayOfMonth, totalMonths, data }) {
      return withTransaction(db, async (tx) => {
        const curRes = await execQuery(
          db,
          tx,
          'SELECT id, notebook_id, start_date, day_of_month, total_months, generated_thru, status FROM recurring_rules WHERE id = ?',
          [ruleId]
        );
        const cur = curRes.rows?.[0];
        if (!cur || Number(cur.notebook_id) !== notebookId) return false;
        const nextDay = dayOfMonth ?? Number(cur.day_of_month);
        const nextTotal = totalMonths === undefined ? (cur.total_months == null ? null : Number(cur.total_months)) : totalMonths;
        const r = await execQuery(
          db,
          tx,
          'UPDATE recurring_rules SET day_of_month = ?, total_months = ?, data = ? WHERE id = ? AND notebook_id = ?',
          [nextDay, nextTotal, data, ruleId, notebookId]
        );
        return Number(r.rowsAffected ?? 0) > 0;
      });
    },
    async applyMaterialization(notebookId, userId, items) {
      return withTransaction(db, async (tx) => {
        let created = 0;
        let skipped = 0;
        for (const it of items) {
          const ruleRes = await execQuery(
            db,
            tx,
            'SELECT id, notebook_id, start_date, day_of_month, total_months, generated_thru, status FROM recurring_rules WHERE id = ?',
            [it.ruleId]
          );
          const rule = ruleRes.rows?.[0];
          if (!rule || Number(rule.notebook_id) !== notebookId) {
            throw new AppError(404, 'Regra recorrente não encontrada.');
          }
          if (rule.status !== 'active') {
            skipped++;
            continue;
          }
          const startYm = String(rule.start_date).slice(0, 7);
          if (it.newThru < startYm) throw new AppError(400, 'Período fora do início da regra.');
          for (const t of it.transactions) {
            const ym = t.date.slice(0, 7);
            if (ym < startYm || ym > it.newThru) {
              throw new AppError(400, 'Data de lançamento fora do período da regra.');
            }
          }
          const info = await execQuery(
            db,
            tx,
            `UPDATE recurring_rules SET generated_thru = ?
             WHERE id = ? AND notebook_id = ? AND status = 'active'
               AND ((generated_thru IS NULL AND ? IS NULL) OR generated_thru = ?)`,
            [it.newThru, it.ruleId, notebookId, it.expectedThru, it.expectedThru]
          );
          if (Number(info.rowsAffected ?? 0) === 0) {
            skipped++;
            continue;
          }
          for (const t of it.transactions) {
            await execQuery(
              db,
              tx,
              'INSERT INTO transactions (user_id, notebook_id, date, data) VALUES (?, ?, ?, ?)',
              [userId, notebookId, t.date, t.data]
            );
            created++;
          }
        }
        return { created, skipped };
      });
    },
  };
};