// 003 — Base para E2EE real: a senha deixa de chegar ao servidor.
//   users.kdf / kdf_iter : como o CLIENTE deriva as chaves ('scrypt-legacy' = conta ainda não migrada).
//   users.auth_hash      : HMAC(pepper, authKey). authKey é derivada no navegador; o servidor nunca vê a senha.
//   notebooks.key_version: incrementa a cada rotação de DEK; escritas com versão velha são recusadas.
//   server_meta          : pepper do servidor (autenticação e salts falsos para usuários inexistentes).
const crypto = require('crypto');

module.exports = {
  name: 'e2ee',
  up(db) {
    db.exec(`
      ALTER TABLE users ADD COLUMN kdf TEXT NOT NULL DEFAULT 'scrypt-legacy' CHECK (kdf IN ('scrypt-legacy', 'pbkdf2-sha256-v1'));
      ALTER TABLE users ADD COLUMN kdf_iter INTEGER CHECK (kdf_iter IS NULL OR kdf_iter BETWEEN 100000 AND 5000000);
      ALTER TABLE users ADD COLUMN auth_hash TEXT CHECK (auth_hash IS NULL OR (length(auth_hash) = 44 AND auth_hash NOT GLOB '*[^A-Za-z0-9+/=]*'));
      ALTER TABLE notebooks ADD COLUMN key_version INTEGER NOT NULL DEFAULT 1 CHECK (key_version >= 1);
      CREATE TABLE server_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
    `);
    db.prepare("INSERT INTO server_meta (key, value) VALUES ('auth_pepper', ?)").run(crypto.randomBytes(32).toString('base64'));
  },
};
