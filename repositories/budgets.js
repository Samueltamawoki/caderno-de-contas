const { withTransaction } = require('./common');

module.exports = function budgetsRepo(db) {
  const q = {
    listMonth: db.prepare(`
      SELECT id, month, category_key AS categoryKey, data, updated_at AS updatedAt
      FROM category_budgets
      WHERE notebook_id = ? AND month = ?
      ORDER BY category_key ASC
    `),
    upsert: db.prepare(`
      INSERT INTO category_budgets (notebook_id, user_id, month, category_key, data, updated_at)
      VALUES (?, ?, ?, ?, ?, datetime('now'))
      ON CONFLICT(notebook_id, month, category_key) DO UPDATE SET
        user_id = excluded.user_id,
        data = excluded.data,
        updated_at = datetime('now')
    `),
    remove: db.prepare('DELETE FROM category_budgets WHERE notebook_id = ? AND month = ? AND category_key = ?'),
  };

  return {
    listMonth(notebookId, month) {
      return q.listMonth.all(notebookId, month);
    },
    upsert(notebookId, userId, month, categoryKey, data) {
      return withTransaction(db, () => {
        q.upsert.run(notebookId, userId, month, categoryKey, data);
        return { month, categoryKey, data };
      });
    },
    remove(notebookId, month, categoryKey) {
      return withTransaction(db, () => {
        return q.remove.run(notebookId, month, categoryKey).changes > 0;
      });
    },
  };
};