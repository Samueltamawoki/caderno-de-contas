// migrations/003_e2ee.js
const crypto = require('crypto');

const execSql = (db, sql, args = []) =>
  typeof db.executeMultiple === 'function' && args.length === 0
    ? db.executeMultiple(sql)
    : db.execute({ sql, args });

module.exports = {
  name: 'e2ee',
  async up(db) {
    await execSql(
      db,
      `
      ALTER TABLE users ADD COLUMN kdf TEXT NOT NULL DEFAULT 'scrypt-legacy' CHECK (kdf IN ('scrypt-legacy', 'pbkdf2-sha256-v1'));
      ALTER TABLE users ADD COLUMN kdf_iter INTEGER CHECK (kdf_iter IS NULL OR kdf_iter BETWEEN 100000 AND 5000000);
      ALTER TABLE users ADD COLUMN auth_hash TEXT CHECK (auth_hash IS NULL OR (length(auth_hash) = 44 AND auth_hash NOT GLOB '*[^A-Za-z0-9+/=]*'));
      ALTER TABLE notebooks ADD COLUMN key_version INTEGER NOT NULL DEFAULT 1 CHECK (key_version >= 1);
      CREATE TABLE server_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
      `
    );
    await db.execute({
      sql: "INSERT INTO server_meta (key, value) VALUES ('auth_pepper', ?)",
      args: [crypto.randomBytes(32).toString('base64')],
    });
  },
};