const migrations = [
  require('./001_baseline'),
  require('./002_constraints_keys_privacy'),
  require('./003_e2ee'),
  require('./004_sessions_rate_limit'),
  require('./005_budgets_recurring_controls'),
];
const LATEST = migrations.length;

function migrate(db) {
  const from = db.prepare('PRAGMA user_version').get().user_version;
  if (from > LATEST) throw new Error(`Banco na versão ${from}, mas o código só conhece até ${LATEST}.`);
  if (from === LATEST) return;
  db.exec('PRAGMA foreign_keys = OFF');
  db.exec('BEGIN IMMEDIATE');
  try {
    for (let v = from; v < LATEST; v++) migrations[v].up(db);
    const violations = db.prepare('PRAGMA foreign_key_check').all();
    if (violations.length) throw new Error(`Violação de chave estrangeira após a migração: ${JSON.stringify(violations.slice(0, 5))}`);
    db.exec(`PRAGMA user_version = ${LATEST}`);
    db.exec('COMMIT');
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  } finally {
    db.exec('PRAGMA foreign_keys = ON');
  }
}

module.exports = { migrate, LATEST };