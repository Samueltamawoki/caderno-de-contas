// repositories/transactions.js
const { withTransaction, execQuery } = require('./common');

function monthRange(ym) {
  const [y, m] = ym.split('-').map(Number);
  const start = `${ym}-01`;
  const lastDay = new Date(Date.UTC(y, m, 0)).getUTCDate();
  return [start, `${ym}-${String(lastDay).padStart(2, '0')}`];
}

function prevMonthStr(ym) {
  const [y, m] = ym.split('-').map(Number);
  const d = new Date(Date.UTC(y, m - 2, 1));
  return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`;
}

module.exports = function transactionsRepo(db) {
  return {
    async add(notebookId, userId, date, data) {
      return withTransaction(db, async (tx) => {
        const info = await execQuery(
          db,
          tx,
          'INSERT INTO transactions (user_id, notebook_id, date, data) VALUES (?, ?, ?, ?)',
          [userId, notebookId, date, data]
        );
        return { id: Number(info.lastInsertRowid), date, data };
      });
    },
    async listMonthAndPrevious(notebookId, ym, tx) {
      const [pStart] = monthRange(prevMonthStr(ym));
      const [, cEnd] = monthRange(ym);
      const res = await execQuery(
        db,
        tx,
        `SELECT id, user_id AS userId, date, data
         FROM transactions
         WHERE notebook_id = ? AND date >= ? AND date <= ?
         ORDER BY date DESC, id DESC`,
        [notebookId, pStart, cEnd]
      );
      return res.rows.map((r) => ({
        id: Number(r.id),
        userId: Number(r.userId),
        date: r.date,
        data: r.data,
      }));
    },
    async findNotebookId(id, tx) {
      const res = await execQuery(db, tx, 'SELECT notebook_id FROM transactions WHERE id = ?', [id]);
      const r = res.rows?.[0];
      return r ? Number(r.notebook_id) : null;
    },
    async update(id, notebookId, date, data) {
      return withTransaction(db, async (tx) => {
        const res = await execQuery(
          db,
          tx,
          'UPDATE transactions SET date = ?, data = ? WHERE id = ? AND notebook_id = ?',
          [date, data, id, notebookId]
        );
        return Number(res.rowsAffected ?? 0) > 0;
      });
    },
    async remove(id, notebookId) {
      return withTransaction(db, async (tx) => {
        const res = await execQuery(
          db,
          tx,
          'DELETE FROM transactions WHERE id = ? AND notebook_id = ?',
          [id, notebookId]
        );
        return Number(res.rowsAffected ?? 0) > 0;
      });
    },
  };
};