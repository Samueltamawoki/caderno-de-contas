const migrations = [
  require('./001_baseline'),
  require('./002_constraints_keys_privacy'),
  require('./003_e2ee'),
  require('./004_sessions_rate_limit'),
  require('./005_budgets_recurring_controls'),
];
const LATEST = migrations.length;

async function migrate(db) {
  const verRes = await db.execute('PRAGMA user_version');
  const from = Number(verRes.rows?.[0]?.user_version ?? verRes.rows?.[0]?.[0] ?? 0);

  if (from > LATEST) {
    throw new Error(`Banco na versão ${from}, mas o código só conhece até ${LATEST}.`);
  }
  if (from === LATEST) return;

  await db.execute('PRAGMA foreign_keys = OFF');
  const tx = await db.transaction('write');
  try {
    for (let v = from; v < LATEST; v++) {
      await migrations[v].up(tx);
    }
    const checkRes = await tx.execute('PRAGMA foreign_key_check');
    if (checkRes.rows && checkRes.rows.length > 0) {
      throw new Error(`Violação de chave estrangeira após a migração: ${JSON.stringify(checkRes.rows.slice(0, 5))}`);
    }
    await tx.execute(`PRAGMA user_version = ${LATEST}`);
    await tx.commit();
  } catch (e) {
    try { await tx.rollback(); } catch {}
    throw e;
  } finally {
    try { tx.close(); } catch {}
    await db.execute('PRAGMA foreign_keys = ON');
  }
}

module.exports = { migrate, LATEST };