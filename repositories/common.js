class AppError extends Error {
  constructor(status, message, code) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

// BEGIN IMMEDIATE/COMMIT com reentrada (chamadas aninhadas reaproveitam a transação externa).
const depth = new WeakMap();
function withTransaction(db, fn) {
  const d = depth.get(db) || 0;
  if (d > 0) return fn();
  db.exec('BEGIN IMMEDIATE');
  depth.set(db, 1);
  try {
    const r = fn();
    db.exec('COMMIT');
    return r;
  } catch (e) {
    try { db.exec('ROLLBACK'); } catch {}
    throw e;
  } finally {
    depth.set(db, 0);
  }
}

const NB_NAME_MAX = 60;
module.exports = { AppError, withTransaction, NB_NAME_MAX };