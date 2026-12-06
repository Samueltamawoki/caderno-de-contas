// repositories/common.js
class AppError extends Error {
  constructor(status, message, code) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

// Transação assíncrona com reentrada (chamadas aninhadas reaproveitam o `tx` ativo).
const activeTx = new WeakMap();

async function withTransaction(db, fn) {
  const existing = activeTx.get(db);
  if (existing) return fn(existing);

  const tx = await db.transaction('write');
  activeTx.set(db, tx);
  try {
    const result = await fn(tx);
    await tx.commit();
    return result;
  } catch (e) {
    try { await tx.rollback(); } catch {}
    throw e;
  } finally {
    activeTx.delete(db);
    try { tx.close(); } catch {}
  }
}

const execQuery = (db, tx, sql, args = []) => (tx || db).execute({ sql, args });

const NB_NAME_MAX = 60;
module.exports = { AppError, withTransaction, execQuery, NB_NAME_MAX };