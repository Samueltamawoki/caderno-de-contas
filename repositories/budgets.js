// repositories/budgets.js
const { withTransaction, execQuery } = require('./common');

module.exports = function budgetsRepo(db) {
  return {
    async listMonth(notebookId, month, tx) {
      const res = await execQuery(
        db,
        tx,
        `SELECT id, month, category_key AS categoryKey, data, updated_at AS updatedAt
         FROM category_budgets
         WHERE notebook_id = ? AND month = ?
         ORDER BY category_key ASC`,
        [notebookId, month]
      );
      return res.rows.map((r) => ({
        id: Number(r.id),
        month: r.month,
        categoryKey: r.categoryKey,
        data: r.data,
        updatedAt: r.updatedAt,
      }));
    },
    async upsert(notebookId, userId, month, categoryKey, data) {
      return withTransaction(db, async (tx) => {
        await execQuery(
          db,
          tx,
          `INSERT INTO category_budgets (notebook_id, user_id, month, category_key, data, updated_at)
           VALUES (?, ?, ?, ?, ?, datetime('now'))
           ON CONFLICT(notebook_id, month, category_key) DO UPDATE SET
             user_id = excluded.user_id,
             data = excluded.data,
             updated_at = datetime('now')`,
          [notebookId, userId, month, categoryKey, data]
        );
        return { month, categoryKey, data };
      });
    },
    async remove(notebookId, month, categoryKey) {
      return withTransaction(db, async (tx) => {
        const res = await execQuery(
          db,
          tx,
          'DELETE FROM category_budgets WHERE notebook_id = ? AND month = ? AND category_key = ?',
          [notebookId, month, categoryKey]
        );
        return Number(res.rowsAffected ?? 0) > 0;
      });
    },
  };
};