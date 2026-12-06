const migrations = [
  require('./001_baseline'),
  require('./002_constraints_keys_privacy'),
  require('./003_e2ee'),
  require('./004_sessions_rate_limit'),
  require('./005_budgets_recurring_controls'),
];
const LATEST = migrations.length;

async function getCurrentVersion(db) {
  try {
    const res = await db.execute('SELECT version FROM _schema_version WHERE id = 1');
    if (res.rows && res.rows.length > 0) {
      return Number(res.rows[0].version ?? res.rows[0][0] ?? 0);
    }
  } catch {
    // Tabela ainda não existe; tenta ler PRAGMA user_version (bancos locais antigos)
  }
  try {
    const verRes = await db.execute('PRAGMA user_version');
    return Number(verRes.rows?.[0]?.user_version ?? verRes.rows?.[0]?.[0] ?? 0);
  } catch {
    return 0;
  }
}

async function migrate(db) {
  const from = await getCurrentVersion(db);
  if (from > LATEST) {
    throw new Error(`Banco na versão ${from}, mas o código só conhece até ${LATEST}.`);
  }
  if (from === LATEST) return;

  await db.execute(
    'CREATE TABLE IF NOT EXISTS _schema_version (id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL)'
  );
  await db.execute({
    sql: 'INSERT OR IGNORE INTO _schema_version (id, version) VALUES (1, ?)',
    args: [from],
  });

  const tx = await db.transaction('write');
  try {
    for (let v = from; v < LATEST; v++) {
      await migrations[v].up(tx);
    }
    await tx.execute({
      sql: 'UPDATE _schema_version SET version = ? WHERE id = 1',
      args: [LATEST],
    });
    await tx.commit();
  } catch (e) {
    try { await tx.rollback(); } catch {}
    throw e;
  } finally {
    try { tx.close(); } catch {}
  }
}

module.exports = { migrate, LATEST };