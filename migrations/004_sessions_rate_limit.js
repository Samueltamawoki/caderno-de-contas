// 004 — Persistência de sessões autenticadas e rate limit de tentativas de login no SQLite.
// Guarda apenas hash SHA-256 do cookie de sessão (nunca o token bruto nem chaves).
module.exports = {
  name: 'sessoes-rate-limit-sqlite',
  up(db) {
    db.exec(`
      CREATE TABLE sessions (
        token_hash TEXT PRIMARY KEY CHECK (length(token_hash) = 44 AND token_hash NOT GLOB '*[^A-Za-z0-9+/=]*'),
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        username TEXT NOT NULL,
        legacy_upgrade INTEGER NOT NULL DEFAULT 0 CHECK (legacy_upgrade IN (0, 1)),
        expires_at INTEGER NOT NULL CHECK (expires_at > 0),
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
      );
      CREATE INDEX idx_sessions_expires ON sessions(expires_at);
      CREATE INDEX idx_sessions_user ON sessions(user_id);

      CREATE TABLE login_attempts (
        ip TEXT PRIMARY KEY CHECK (length(ip) BETWEEN 1 AND 128),
        attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
        reset_at INTEGER NOT NULL CHECK (reset_at > 0)
      );
      CREATE INDEX idx_login_attempts_reset ON login_attempts(reset_at);
    `);
  },
};