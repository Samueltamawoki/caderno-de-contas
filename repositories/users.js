const crypto = require('crypto');
const C = require('../crypto-utils'); // SÓ para migrar contas do esquema antigo (scrypt no servidor)
const { AppError, withTransaction } = require('./common');
const notebooksRepo = require('./notebooks');

const KDF = 'pbkdf2-sha256-v1';
const DEFAULT_ITERATIONS = 600000;
const SEALED = 'sealed-x25519-v1';

module.exports = function usersRepo(db) {
  const notebooks = notebooksRepo(db);
  const pepper = Buffer.from(db.prepare("SELECT value FROM server_meta WHERE key = 'auth_pepper'").get().value, 'base64');
  const hmac = (label, data) => crypto.createHmac('sha256', pepper).update(label).update(data).digest();
  // authKey chega do navegador (derivada da senha, 32 bytes). O banco guarda só HMAC(pepper, authKey).
  const authHash = (authKeyB64) => hmac('auth:', Buffer.from(authKeyB64, 'base64')).toString('base64');
  const DUMMY_HASH = Buffer.from(authHash(Buffer.alloc(32).toString('base64')));

  const q = {
    byId: db.prepare('SELECT * FROM users WHERE id = ?'),
    byName: db.prepare('SELECT * FROM users WHERE username = ?'),
    insert: db.prepare(`INSERT INTO users (username, salt, wrapped_key, public_key, wrapped_private_key, kdf, kdf_iter, auth_hash)
                        VALUES (?, ?, ?, ?, ?, '${KDF}', ?, ?)`),
    upgrade: db.prepare(`UPDATE users SET salt = ?, wrapped_key = ?, kdf = '${KDF}', kdf_iter = ?, auth_hash = ? WHERE id = ? AND kdf = 'scrypt-legacy'`),
    setPasswordMaterial: db.prepare(`
      UPDATE users SET salt = ?, wrapped_key = ?, kdf = '${KDF}', kdf_iter = ?, auth_hash = ?
      WHERE id = ? AND kdf = '${KDF}' AND auth_hash IS NOT NULL
    `),
    setKeys: db.prepare('UPDATE users SET public_key = ?, wrapped_private_key = ? WHERE id = ?'),
    insNb: db.prepare('INSERT INTO notebooks (owner_id, name_enc) VALUES (?, ?)'),
    insMember: db.prepare('INSERT INTO notebook_members (notebook_id, user_id, role, wrapped_dek, wrap_scheme) VALUES (?, ?, ?, ?, ?)'),
    legacyMemberships: db.prepare(`
      SELECT m.notebook_id, m.role, m.wrapped_dek, m.wrap_scheme, n.owner_id, n.name_enc, n.name_legacy, k.share_secret
      FROM notebook_members m JOIN notebooks n ON n.id = m.notebook_id
      LEFT JOIN legacy_notebook_keys k ON k.notebook_id = m.notebook_id
      WHERE m.user_id = ? AND m.wrap_scheme <> 'sealed-x25519-v1'`),
    sealMember: db.prepare("UPDATE notebook_members SET wrapped_dek = ?, wrap_scheme = 'sealed-x25519-v1' WHERE notebook_id = ? AND user_id = ?"),
    setName: db.prepare('UPDATE notebooks SET name_enc = ?, name_legacy = NULL WHERE id = ?'),
    stillLegacy: db.prepare("SELECT 1 FROM notebook_members WHERE notebook_id = ? AND wrap_scheme = 'legacy-share-secret'"),
    dropLegacyKey: db.prepare('DELETE FROM legacy_notebook_keys WHERE notebook_id = ?'),
    pendingTx: db.prepare('SELECT * FROM legacy_pending_transactions WHERE user_id = ?'),
    pendingRules: db.prepare('SELECT * FROM legacy_pending_rules WHERE user_id = ?'),
    insTx: db.prepare('INSERT INTO transactions (user_id, notebook_id, date, data, created_at) VALUES (?, ?, ?, ?, ?)'),
    insRule: db.prepare(`INSERT INTO recurring_rules (user_id, notebook_id, start_date, day_of_month, total_months, generated_thru, data, created_at)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`),
    delPendingTx: db.prepare('DELETE FROM legacy_pending_transactions WHERE user_id = ?'),
    delPendingRules: db.prepare('DELETE FROM legacy_pending_rules WHERE user_id = ?'),
  };

  function kdfParams(username) {
    const u = q.byName.get(username);
    if (!u) return { salt: hmac('salt:', username).subarray(0, 16).toString('base64'), kdf: KDF, iterations: DEFAULT_ITERATIONS };
    return { salt: u.salt, kdf: u.kdf, iterations: u.kdf_iter };
  }

  function register(p) {
    return withTransaction(db, () => {
      if (q.byName.get(p.username)) throw new AppError(409, 'Esse usuário já existe.');
      const userId = Number(q.insert.run(p.username, p.salt, p.wrappedKey, p.publicKey, p.wrappedPrivateKey, p.kdfIter, authHash(p.authKey)).lastInsertRowid);
      notebooks.create(userId, p.notebook);
      return { userId, username: p.username };
    });
  }

  function login(username, authKey) {
    const u = q.byName.get(username);
    const given = Buffer.from(authHash(authKey));
    const expected = u && u.kdf === KDF && u.auth_hash ? Buffer.from(u.auth_hash) : DUMMY_HASH;
    const ok = crypto.timingSafeEqual(given, expected) && u && u.kdf === KDF && u.auth_hash;
    if (!ok) throw new AppError(401, 'Usuário ou senha incorretos.');
    return { userId: u.id, username: u.username, wrappedKey: u.wrapped_key, publicKey: u.public_key, wrappedPrivateKey: u.wrapped_private_key };
  }

  function changePassword(userId, { currentAuthKey, salt, kdfIter, authKey, wrappedKey }) {
    return withTransaction(db, () => {
      const u = q.byId.get(userId);
      if (!u || u.kdf !== KDF || !u.auth_hash) {
        throw new AppError(409, 'Conclua a migração da conta antes de trocar a senha.');
      }
      const given = Buffer.from(authHash(currentAuthKey));
      const expected = Buffer.from(u.auth_hash);
      if (!crypto.timingSafeEqual(given, expected)) {
        throw new AppError(401, 'Senha atual incorreta.');
      }
      const nextHash = authHash(authKey);
      if (crypto.timingSafeEqual(Buffer.from(nextHash), expected)) {
        throw new AppError(400, 'A nova senha deve ser diferente da senha atual.');
      }
      const r = q.setPasswordMaterial.run(salt, wrappedKey, kdfIter, nextHash, userId);
      if (!r.changes) throw new AppError(409, 'Não foi possível atualizar a senha.');
      return { userId: u.id, username: u.username };
    });
  }

  function legacyCreateNotebook(actor, name, dek) {
    const id = Number(q.insNb.run(actor.userId, C.encrypt(Buffer.from(name), dek)).lastInsertRowid);
    q.insMember.run(id, actor.userId, 'owner', C.sealTo(actor.publicKey, dek), SEALED);
    return { id };
  }

  function upgradeLegacy(user, kek, masterKey, actor) {
    const salt = user.salt;
    for (const m of q.legacyMemberships.all(user.id)) {
      let dek;
      try {
        dek = m.wrap_scheme === 'legacy-owner-kek'
          ? C.decrypt(m.wrapped_dek, kek)
          : C.decrypt(m.wrapped_dek, C.legacyMemberKey(m.share_secret, salt));
      } catch { continue; }
      try {
        q.sealMember.run(C.sealTo(actor.publicKey, dek), m.notebook_id, user.id);
        if (m.owner_id === user.id && !m.name_enc) q.setName.run(C.encrypt(Buffer.from(m.name_legacy), dek), m.notebook_id);
      } finally { dek.fill(0); }
      if (!q.stillLegacy.get(m.notebook_id)) q.dropLegacyKey.run(m.notebook_id);
    }
    const tx = q.pendingTx.all(user.id);
    const rules = q.pendingRules.all(user.id);
    if (tx.length || rules.length) {
      const nb = legacyCreateNotebook(actor, `Caderno de ${user.username}`, masterKey);
      for (const t of tx) q.insTx.run(user.id, nb.id, t.date, t.data, t.created_at);
      for (const r of rules) q.insRule.run(user.id, nb.id, r.start_date, r.day_of_month, r.total_months, r.generated_thru, r.data, r.created_at);
      q.delPendingTx.run(user.id); q.delPendingRules.run(user.id);
    }
  }

  function legacyLogin(username, password) {
    const user = q.byName.get(username);
    let kek, masterKey;
    try {
      if (!user || user.kdf !== 'scrypt-legacy') throw new Error('no legacy user');
      ({ kek, masterKey } = C.unlockUser(password, user.salt, user.wrapped_key));
    } catch {
      throw new AppError(401, 'Usuário ou senha incorretos.');
    }
    try {
      return withTransaction(db, () => {
        let { public_key: publicKey, wrapped_private_key: wrapped } = user;
        let privateKey;
        if (!publicKey) {
          const kp = C.attachKeyPair(masterKey);
          q.setKeys.run(kp.publicKey, kp.wrappedPrivateKey, user.id);
          ({ publicKey, privateKey } = kp);
          wrapped = kp.wrappedPrivateKey;
        } else {
          privateKey = C.unlockPrivateKey(masterKey, publicKey, wrapped);
        }
        const actor = { userId: user.id, username: user.username, publicKey, privateKey };
        upgradeLegacy(user, kek, masterKey, actor);
        return {
          userId: user.id, username: user.username, publicKey, wrappedPrivateKey: wrapped,
          masterKey: Buffer.from(masterKey).toString('base64'),
        };
      });
    } finally { kek.fill(0); masterKey.fill(0); }
  }

  function upgradeToE2ee(userId, p) {
    return withTransaction(db, () => {
      const r = q.upgrade.run(p.salt, p.wrappedKey, p.kdfIter, authHash(p.authKey), userId);
      if (!r.changes) throw new AppError(409, 'Conta já migrada.');
      return true;
    });
  }

  return { kdfParams, register, login, changePassword, legacyLogin, upgradeToE2ee };
};