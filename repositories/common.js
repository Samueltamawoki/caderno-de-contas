class AppError extends Error {
  constructor(status, message, code) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function withTransaction(db, fn, outerTx) {
  if (outerTx) return fn(outerTx);

  const tx = await db.transaction('write');
  try {
    const result = await fn(tx);
    await tx.commit();
    return result;
  } catch (e) {
    try { await tx.rollback(); } catch {}
    throw e;
  } finally {
    try { tx.close(); } catch {}
  }
}

const execQuery = (db, tx, sql, args = []) => (tx || db).execute({ sql, args });

const NB_NAME_MAX = 60;
module.exports = { AppError, withTransaction, execQuery, NB_NAME_MAX };