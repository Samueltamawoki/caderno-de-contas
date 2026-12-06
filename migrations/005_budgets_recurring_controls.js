const execSql = (db, sql, args = []) =>
  typeof db.executeMultiple === 'function' && args.length === 0
    ? db.executeMultiple(sql)
    : db.execute({ sql, args });

module.exports = {
  name: 'budgets-e-controle-recorrencias',
  async up(db) {
    await execSql(
      db,
      `
      ALTER TABLE recurring_rules
        ADD COLUMN status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'paused', 'cancelled'));

      CREATE INDEX idx_rec_notebook_status ON recurring_rules(notebook_id, status);

      CREATE TABLE category_budgets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        notebook_id INTEGER NOT NULL REFERENCES notebooks(id) ON DELETE CASCADE,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
        month TEXT NOT NULL CHECK (length(month) = 7 AND substr(month, 5, 1) = '-' AND month GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]'),
        category_key TEXT NOT NULL CHECK (length(trim(category_key)) BETWEEN 1 AND 64),
        data TEXT NOT NULL CHECK (length(data) BETWEEN 40 AND 8192 AND data NOT GLOB '*[^A-Za-z0-9+/=]*'),
        updated_at TEXT NOT NULL DEFAULT (datetime('now')),
        UNIQUE (notebook_id, month, category_key)
      );

      CREATE INDEX idx_budgets_notebook_month ON category_budgets(notebook_id, month);
      `
    );
  },
};