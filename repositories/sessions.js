// repositories/sessions.js
const crypto = require('crypto');
const { withTransaction, execQuery } = require('./common');

function hashToken(sid) {
  return crypto.createHash('sha256').update(String(sid || '')).digest('base64');
}

module.exports = function sessionsRepo(db) {
  async function create(sid, { userId, username, legacyUpgrade = false, ttlMs }) {
    const expiresAt = Date.now() + ttlMs;
    const tokenHash = hashToken(sid);
    await withTransaction(db, async (tx) => {
      await execQuery(
        db,
        tx,
        `INSERT INTO sessions (token_hash, user_id, username, legacy_upgrade, expires_at)
         VALUES (?, ?, ?, ?, ?)`,
        [tokenHash, userId, username, legacyUpgrade ? 1 : 0, expiresAt]
      );
    });
    return { userId, username, legacyUpgrade: Boolean(legacyUpgrade), expiresAt };
  }

  async function findValid(sid, now = Date.now()) {
    if (!sid) return null;
    const tokenHash = hashToken(sid);
    const res = await execQuery(
      db,
      null,
      'SELECT token_hash, user_id, username, legacy_upgrade, expires_at FROM sessions WHERE token_hash = ?',
      [tokenHash]
    );
    const row = res.rows?.[0];
    if (!row) return null;
    if (Number(row.expires_at) <= now) {
      await withTransaction(db, async (tx) => {
        await execQuery(db, tx, 'DELETE FROM sessions WHERE token_hash = ?', [tokenHash]);
      });
      return null;
    }
    return {
      tokenHash,
      userId: Number(row.user_id),
      username: row.username,
      legacyUpgrade: Boolean(Number(row.legacy_upgrade)),
      expiresAt: Number(row.expires_at),
    };
  }

  async function setLegacyUpgrade(tokenHash, value) {
    await withTransaction(db, async (tx) => {
      await execQuery(
        db,
        tx,
        'UPDATE sessions SET legacy_upgrade = ? WHERE token_hash = ?',
        [value ? 1 : 0, tokenHash]
      );
    });
  }

  async function destroy(sid) {
    if (!sid) return;
    const tokenHash = hashToken(sid);
    await withTransaction(db, async (tx) => {
      await execQuery(db, tx, 'DELETE FROM sessions WHERE token_hash = ?', [tokenHash]);
    });
  }

  async function rotateAfterPasswordChange(userId, currentTokenHash, { sid, username, ttlMs }) {
    const expiresAt = Date.now() + ttlMs;
    const nextHash = hashToken(sid);
    await withTransaction(db, async (tx) => {
      await execQuery(
        db,
        tx,
        'DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?',
        [userId, currentTokenHash]
      );
      if (currentTokenHash && currentTokenHash !== nextHash) {
        await execQuery(db, tx, 'DELETE FROM sessions WHERE token_hash = ?', [currentTokenHash]);
      }
      await execQuery(
        db,
        tx,
        `INSERT INTO sessions (token_hash, user_id, username, legacy_upgrade, expires_at)
         VALUES (?, ?, ?, 0, ?)`,
        [nextHash, userId, username, expiresAt]
      );
    });
    return { expiresAt };
  }

  async function checkRateLimit(ip, { maxAttempts = 8, now = Date.now() } = {}) {
    const key = String(ip || 'unknown').slice(0, 128);
    const res = await execQuery(db, null, 'SELECT ip, attempts, reset_at FROM login_attempts WHERE ip = ?', [key]);
    const row = res.rows?.[0];
    if (!row) return { blocked: false, ip: key };
    if (Number(row.reset_at) <= now) {
      await withTransaction(db, async (tx) => {
        await execQuery(db, tx, 'DELETE FROM login_attempts WHERE ip = ?', [key]);
      });
      return { blocked: false, ip: key };
    }
    return {
      blocked: Number(row.attempts) >= maxAttempts,
      ip: key,
      resetAt: Number(row.reset_at),
    };
  }

  async function recordFailedAttempt(ip, { windowMs = 10 * 60_000, now = Date.now() } = {}) {
    const key = String(ip || 'unknown').slice(0, 128);
    await withTransaction(db, async (tx) => {
      const curRes = await execQuery(db, tx, 'SELECT ip, attempts, reset_at FROM login_attempts WHERE ip = ?', [key]);
      const cur = curRes.rows?.[0];
      if (!cur || Number(cur.reset_at) <= now) {
        await execQuery(
          db,
          tx,
          `INSERT INTO login_attempts (ip, attempts, reset_at) VALUES (?, ?, ?)
           ON CONFLICT(ip) DO UPDATE SET attempts = excluded.attempts, reset_at = excluded.reset_at`,
          [key, 1, now + windowMs]
        );
      } else {
        await execQuery(
          db,
          tx,
          `INSERT INTO login_attempts (ip, attempts, reset_at) VALUES (?, ?, ?)
           ON CONFLICT(ip) DO UPDATE SET attempts = excluded.attempts, reset_at = excluded.reset_at`,
          [key, Number(cur.attempts) + 1, Number(cur.reset_at)]
        );
      }
    });
  }

  async function cleanupExpired(now = Date.now()) {
    await withTransaction(db, async (tx) => {
      await execQuery(db, tx, 'DELETE FROM sessions WHERE expires_at <= ?', [now]);
      await execQuery(db, tx, 'DELETE FROM login_attempts WHERE reset_at <= ?', [now]);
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