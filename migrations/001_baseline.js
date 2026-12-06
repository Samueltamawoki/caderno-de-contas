// migrations/001_baseline.js
const execSql = (db, sql, args = []) =>
  typeof db.executeMultiple === 'function' && args.length === 0
    ? db.executeMultiple(sql)
    : db.execute({ sql, args });

module.exports = {
  name: 'baseline-legado',
  async up(db) {
    await execSql(
      db,
      `
      CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE, salt TEXT NOT NULL, wrapped_key TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now')));
      CREATE TABLE IF NOT EXISTS notebooks (
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
        owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        share_secret TEXT NOT NULL, wrapped_dek TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now')));
      CREATE TABLE IF NOT EXISTS notebook_members (
        notebook_id INTEGER NOT NULL REFERENCES notebooks(id) ON DELETE CASCADE,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        role TEXT NOT NULL CHECK (role IN ('owner','member')), wrapped_dek TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        PRIMARY KEY (notebook_id, user_id));
      CREATE TABLE IF NOT EXISTS transactions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        notebook_id INTEGER REFERENCES notebooks(id) ON DELETE CASCADE,
        date TEXT NOT NULL, data TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now')));
      CREATE TABLE IF NOT EXISTS recurring_rules (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        notebook_id INTEGER NOT NULL REFERENCES notebooks(id) ON DELETE CASCADE,
        start_date TEXT NOT NULL,
        day_of_month INTEGER NOT NULL CHECK (day_of_month BETWEEN 1 AND 28),
        total_months INTEGER, generated_thru TEXT, data TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now')));
      `
    );

    const cols = async (t) => {
      const res = await db.execute(`PRAGMA table_info(${t})`);
      return res.rows.map((c) => c.name);
    };

    const txCols = await cols('transactions');
    if (!txCols.includes('notebook_id')) {
      await db.execute('ALTER TABLE transactions ADD COLUMN notebook_id INTEGER REFERENCES notebooks(id) ON DELETE CASCADE');
    }

    const recCols = await cols('recurring_rules');
    for (const [c, ddl] of [['total_months', 'INTEGER'], ['generated_thru', 'TEXT']]) {
      if (!recCols.includes(c)) {
        await db.execute(`ALTER TABLE recurring_rules ADD COLUMN ${c} ${ddl}`);
      }
    }
  },
};