const { withTransaction } = require('./common');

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
  const q = {
    insert: db.prepare('INSERT INTO transactions (user_id, notebook_id, date, data) VALUES (?, ?, ?, ?)'),
    range: db.prepare('SELECT id, user_id AS userId, date, data FROM transactions WHERE notebook_id = ? AND date >= ? AND date <= ? ORDER BY date DESC, id DESC'),
    nbOf: db.prepare('SELECT notebook_id FROM transactions WHERE id = ?'),
    update: db.prepare('UPDATE transactions SET date = ?, data = ? WHERE id = ? AND notebook_id = ?'),
    del: db.prepare('DELETE FROM transactions WHERE id = ? AND notebook_id = ?'),
  };
  return {
    add(notebookId, userId, date, data) {
      return withTransaction(db, () => {
        const info = q.insert.run(userId, notebookId, date, data);
        return { id: Number(info.lastInsertRowid), date, data };
      });
    },
    listMonthAndPrevious(notebookId, ym) {
      const [pStart] = monthRange(prevMonthStr(ym));
      const [, cEnd] = monthRange(ym);
      return q.range.all(notebookId, pStart, cEnd);
    },
    findNotebookId(id) {
      const r = q.nbOf.get(id);
      return r ? r.notebook_id : null;
    },
    update(id, notebookId, date, data) {
      return withTransaction(db, () => {
        const r = q.update.run(date, data, id, notebookId);
        return r.changes > 0;
      });
    },
    remove(id, notebookId) {
      return withTransaction(db, () => {
        const r = q.del.run(id, notebookId);
        return r.changes > 0;
      });
    },
  };
};