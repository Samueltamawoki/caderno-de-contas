const crypto = require('crypto');
const { withTransaction } = require('./common');

function hashToken(sid) {
  return crypto.createHash('sha256').update(String(sid || '')).digest('base64');
}

module.exports = function sessionsRepo(db) {
  const q = {
    insertSession: db.prepare(`
      INSERT INTO sessions (token_hash, user_id, username, legacy_upgrade, expires_at)
      VALUES (?, ?, ?, ?, ?)
    `),
    getSession: db.prepare(`
      SELECT token_hash, user_id, username, legacy_upgrade, expires_at
      FROM sessions WHERE token_hash = ?
    `),
    deleteSession: db.prepare('DELETE FROM sessions WHERE token_hash = ?'),
    deleteUserSessionsExcept: db.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?'),
    purgeExpiredSessions: db.prepare('DELETE FROM sessions WHERE expires_at <= ?'),

    getAttempt: db.prepare('SELECT ip, attempts, reset_at FROM login_attempts WHERE ip = ?'),
    upsertAttempt: db.prepare(`
      INSERT INTO login_attempts (ip, attempts, reset_at) VALUES (?, ?, ?)
      ON CONFLICT(ip) DO UPDATE SET attempts = excluded.attempts, reset_at = excluded.reset_at
    `),
    deleteAttempt: db.prepare('DELETE FROM login_attempts WHERE ip = ?'),
    purgeExpiredAttempts: db.prepare('DELETE FROM login_attempts WHERE reset_at <= ?'),
  };

  function create(sid, { userId, username, legacyUpgrade = false, ttlMs }) {
    const expiresAt = Date.now() + ttlMs;
    const tokenHash = hashToken(sid);
    withTransaction(db, () => {
      q.insertSession.run(tokenHash, userId, username, legacyUpgrade ? 1 : 0, expiresAt);
    });
    return { userId, username, legacyUpgrade: Boolean(legacyUpgrade), expiresAt };
  }

  function findValid(sid, now = Date.now()) {
    if (!sid) return null;
    const tokenHash = hashToken(sid);
    const row = q.getSession.get(tokenHash);
    if (!row) return null;
    if (Number(row.expires_at) <= now) {
      withTransaction(db, () => {
        q.deleteSession.run(tokenHash);
      });
      return null;
    }
    return {
      tokenHash,
      userId: row.user_id,
      username: row.username,
      legacyUpgrade: Boolean(row.legacy_upgrade),
      expiresAt: Number(row.expires_at),
    };
  }

  function setLegacyUpgrade(tokenHash, value) {
    withTransaction(db, () => {
      db.prepare('UPDATE sessions SET legacy_upgrade = ? WHERE token_hash = ?').run(value ? 1 : 0, tokenHash);
    });
  }

  function destroy(sid) {
    if (!sid) return;
    const tokenHash = hashToken(sid);
    withTransaction(db, () => {
      q.deleteSession.run(tokenHash);
    });
  }

  function rotateAfterPasswordChange(userId, currentTokenHash, { sid, username, ttlMs }) {
    const expiresAt = Date.now() + ttlMs;
    const nextHash = hashToken(sid);
    withTransaction(db, () => {
      q.deleteUserSessionsExcept.run(userId, currentTokenHash);
      if (currentTokenHash && currentTokenHash !== nextHash) {
        q.deleteSession.run(currentTokenHash);
      }
      q.insertSession.run(nextHash, userId, username, 0, expiresAt);
    });
    return { expiresAt };
  }

  function checkRateLimit(ip, { maxAttempts = 8, now = Date.now() } = {}) {
    const key = String(ip || 'unknown').slice(0, 128);
    const row = q.getAttempt.get(key);
    if (!row) return { blocked: false, ip: key };
    if (Number(row.reset_at) <= now) {
      withTransaction(db, () => {
        q.deleteAttempt.run(key);
      });
      return { blocked: false, ip: key };
    }
    return { blocked: Number(row.attempts) >= maxAttempts, ip: key, resetAt: Number(row.reset_at) };
  }

  function recordFailedAttempt(ip, { windowMs = 10 * 60_000, now = Date.now() } = {}) {
    const key = String(ip || 'unknown').slice(0, 128);
    withTransaction(db, () => {
      const cur = q.getAttempt.get(key);
      if (!cur || Number(cur.reset_at) <= now) {
        q.upsertAttempt.run(key, 1, now + windowMs);
      } else {
        q.upsertAttempt.run(key, Number(cur.attempts) + 1, Number(cur.reset_at));
      }
    });
  }

  function cleanupExpired(now = Date.now()) {
    withTransaction(db, () => {
      q.purgeExpiredSessions.run(now);
      q.purgeExpiredAttempts.run(now);
    });
  }

  return {
    create,
    findValid,
    setLegacyUpgrade,
    destroy,
    rotateAfterPasswordChange,
    checkRateLimit,
    recordFailedAttempt,
    cleanupExpired,
  };
};