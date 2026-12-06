const crypto = require('crypto');
const C = require('../crypto-utils');
const { AppError, withTransaction, execQuery } = require('./common');
const notebooksRepo = require('./notebooks');

const KDF = 'pbkdf2-sha256-v1';
const DEFAULT_ITERATIONS = 600000;
const SEALED = 'sealed-x25519-v1';

module.exports = function usersRepo(db) {
  const notebooks = notebooksRepo(db);

  async function getPepper(tx) {
    const res = await execQuery(db, tx, "SELECT value FROM server_meta WHERE key = 'auth_pepper'");
    const val = res.rows?.[0]?.value;
    if (!val) throw new Error('auth_pepper não encontrado em server_meta');
    return Buffer.from(val, 'base64');
  }

  function hmacWith(pepper, label, data) {
    return crypto.createHmac('sha256', pepper).update(label).update(data).digest();
  }

  function authHashWith(pepper, authKeyB64) {
    return hmacWith(pepper, 'auth:', Buffer.from(authKeyB64, 'base64')).toString('base64');
  }

  async function kdfParams(username, tx) {
    const pepper = await getPepper(tx);
    const res = await execQuery(db, tx, 'SELECT * FROM users WHERE username = ?', [username]);
    const u = res.rows?.[0];
    if (!u) {
      return {
        salt: hmacWith(pepper, 'salt:', username).subarray(0, 16).toString('base64'),
        kdf: KDF,
        iterations: DEFAULT_ITERATIONS,
      };
    }
    return {
      salt: u.salt,
      kdf: u.kdf,
      iterations: u.kdf_iter == null ? null : Number(u.kdf_iter),
    };
  }

  async function register(p, outerTx) {
    return withTransaction(db, async (tx) => {
      const active = outerTx || tx;
      const existsRes = await execQuery(db, active, 'SELECT id FROM users WHERE username = ?', [p.username]);
      if (existsRes.rows.length > 0) {
        throw new AppError(409, 'Esse usuário já existe.');
      }
      const pepper = await getPepper(active);
      const ins = await execQuery(
        db,
        active,
        `INSERT INTO users (username, salt, wrapped_key, public_key, wrapped_private_key, kdf, kdf_iter, auth_hash)
         VALUES (?, ?, ?, ?, ?, '${KDF}', ?, ?)`,
        [p.username, p.salt, p.wrappedKey, p.publicKey, p.wrappedPrivateKey, p.kdfIter, authHashWith(pepper, p.authKey)]
      );
      const userId = Number(ins.lastInsertRowid);
      await notebooks.create(userId, p.notebook, active);
      return { userId, username: p.username };
    });
  }

  async function login(username, authKey, tx) {
    const pepper = await getPepper(tx);
    const dummyHash = Buffer.from(authHashWith(pepper, Buffer.alloc(32).toString('base64')));
    const res = await execQuery(db, tx, 'SELECT * FROM users WHERE username = ?', [username]);
    const u = res.rows?.[0];
    const given = Buffer.from(authHashWith(pepper, authKey));
    const expected = u && u.kdf === KDF && u.auth_hash ? Buffer.from(u.auth_hash) : dummyHash;
    const ok = given.length === expected.length && crypto.timingSafeEqual(given, expected) && u && u.kdf === KDF && u.auth_hash;
    if (!ok) {
      throw new AppError(401, 'Usuário ou senha incorretos.');
    }
    return {
      userId: Number(u.id),
      username: u.username,
      wrappedKey: u.wrapped_key,
      publicKey: u.public_key,
      wrappedPrivateKey: u.wrapped_private_key,
    };
  }

  async function changePassword(userId, { currentAuthKey, salt, kdfIter, authKey, wrappedKey }, outerTx) {
    return withTransaction(db, async (tx) => {
      const active = outerTx || tx;
      const res = await execQuery(db, active, 'SELECT * FROM users WHERE id = ?', [userId]);
      const u = res.rows?.[0];
      if (!u || u.kdf !== KDF || !u.auth_hash) {
        throw new AppError(409, 'Conclua a migração da conta antes de trocar a senha.');
      }
      const pepper = await getPepper(active);
      const given = Buffer.from(authHashWith(pepper, currentAuthKey));
      const expected = Buffer.from(u.auth_hash);
      if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
        throw new AppError(401, 'Senha atual incorreta.');
      }
      const nextHash = authHashWith(pepper, authKey);
      const nextBuf = Buffer.from(nextHash);
      if (nextBuf.length === expected.length && crypto.timingSafeEqual(nextBuf, expected)) {
        throw new AppError(400, 'A nova senha deve ser diferente da senha atual.');
      }
      const upd = await execQuery(
        db,
        active,
        `UPDATE users SET salt = ?, wrapped_key = ?, kdf = '${KDF}', kdf_iter = ?, auth_hash = ?
         WHERE id = ? AND kdf = '${KDF}' AND auth_hash IS NOT NULL`,
        [salt, wrappedKey, kdfIter, nextHash, userId]
      );
      if (!Number(upd.rowsAffected ?? 0)) {
        throw new AppError(409, 'Não foi possível atualizar a senha.');
      }
      return { userId: Number(u.id), username: u.username };
    });
  }

  async function legacyCreateNotebook(actor, name, dek, tx) {
    const insNb = await execQuery(
      db,
      tx,
      'INSERT INTO notebooks (owner_id, name_enc) VALUES (?, ?)',
      [actor.userId, C.encrypt(Buffer.from(name), dek)]
    );
    const id = Number(insNb.lastInsertRowid);
    await execQuery(
      db,
      tx,
      'INSERT INTO notebook_members (notebook_id, user_id, role, wrapped_dek, wrap_scheme) VALUES (?, ?, ?, ?, ?)',
      [id, actor.userId, 'owner', C.sealTo(actor.publicKey, dek), SEALED]
    );
    return { id };
  }

  async function upgradeLegacy(user, kek, masterKey, actor, tx) {
    const salt = user.salt;
    const memRes = await execQuery(
      db,
      tx,
      `SELECT m.notebook_id, m.role, m.wrapped_dek, m.wrap_scheme, n.owner_id, n.name_enc, n.name_legacy, k.share_secret
       FROM notebook_members m JOIN notebooks n ON n.id = m.notebook_id
       LEFT JOIN legacy_notebook_keys k ON k.notebook_id = m.notebook_id
       WHERE m.user_id = ? AND m.wrap_scheme <> 'sealed-x25519-v1'`,
      [user.id]
    );

    for (const m of memRes.rows) {
      let dek;
      try {
        dek = m.wrap_scheme === 'legacy-owner-kek'
          ? C.decrypt(m.wrapped_dek, kek)
          : C.decrypt(m.wrapped_dek, C.legacyMemberKey(m.share_secret, salt));
      } catch {
        continue;
      }
      try {
        await execQuery(
          db,
          tx,
          "UPDATE notebook_members SET wrapped_dek = ?, wrap_scheme = 'sealed-x25519-v1' WHERE notebook_id = ? AND user_id = ?",
          [C.sealTo(actor.publicKey, dek), m.notebook_id, user.id]
        );
        if (Number(m.owner_id) === Number(user.id) && !m.name_enc) {
          await execQuery(
            db,
            tx,
            'UPDATE notebooks SET name_enc = ?, name_legacy = NULL WHERE id = ?',
            [C.encrypt(Buffer.from(m.name_legacy), dek), m.notebook_id]
          );
        }
      } finally {
        dek.fill(0);
      }

      const stillRes = await execQuery(
        db,
        tx,
        "SELECT 1 FROM notebook_members WHERE notebook_id = ? AND wrap_scheme = 'legacy-share-secret' LIMIT 1",
        [m.notebook_id]
      );
      if (stillRes.rows.length === 0) {
        await execQuery(db, tx, 'DELETE FROM legacy_notebook_keys WHERE notebook_id = ?', [m.notebook_id]);
      }
    }

    const txRes = await execQuery(db, tx, 'SELECT * FROM legacy_pending_transactions WHERE user_id = ?', [user.id]);
    const rulesRes = await execQuery(db, tx, 'SELECT * FROM legacy_pending_rules WHERE user_id = ?', [user.id]);
    if (txRes.rows.length || rulesRes.rows.length) {
      const nb = await legacyCreateNotebook(actor, `Caderno de ${user.username}`, masterKey, tx);
      for (const t of txRes.rows) {
        await execQuery(
          db,
          tx,
          'INSERT INTO transactions (user_id, notebook_id, date, data, created_at) VALUES (?, ?, ?, ?, ?)',
          [user.id, nb.id, t.date, t.data, t.created_at]
        );
      }
      for (const r of rulesRes.rows) {
        await execQuery(
          db,
          tx,
          `INSERT INTO recurring_rules (user_id, notebook_id, start_date, day_of_month, total_months, generated_thru, data, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          [user.id, nb.id, r.start_date, r.day_of_month, r.total_months, r.generated_thru, r.data, r.created_at]
        );
      }
      await execQuery(db, tx, 'DELETE FROM legacy_pending_transactions WHERE user_id = ?', [user.id]);
      await execQuery(db, tx, 'DELETE FROM legacy_pending_rules WHERE user_id = ?', [user.id]);
    }
  }

  async function legacyLogin(username, password) {
    const userRes = await execQuery(db, null, 'SELECT * FROM users WHERE username = ?', [username]);
    const user = userRes.rows?.[0];
    let kek, masterKey;
    try {
      if (!user || user.kdf !== 'scrypt-legacy') throw new Error('no legacy user');
      ({ kek, masterKey } = C.unlockUser(password, user.salt, user.wrapped_key));
    } catch {
      throw new AppError(401, 'Usuário ou senha incorretos.');
    }
    try {
      return await withTransaction(db, async (tx) => {
        let { public_key: publicKey, wrapped_private_key: wrapped } = user;
        let privateKey;
        if (!publicKey) {
          const kp = C.attachKeyPair(masterKey);
          await execQuery(
            db,
            tx,
            'UPDATE users SET public_key = ?, wrapped_private_key = ? WHERE id = ?',
            [kp.publicKey, kp.wrappedPrivateKey, user.id]
          );
          ({ publicKey, privateKey } = kp);
          wrapped = kp.wrappedPrivateKey;
        } else {
          privateKey = C.unlockPrivateKey(masterKey, publicKey, wrapped);
        }
        const actor = { userId: Number(user.id), username: user.username, publicKey, privateKey };
        await upgradeLegacy(user, kek, masterKey, actor, tx);
        return {
          userId: Number(user.id),
          username: user.username,
          publicKey,
          wrappedPrivateKey: wrapped,
          masterKey: Buffer.from(masterKey).toString('base64'),
        };
      });
    } finally {
      if (kek) kek.fill(0);
      if (masterKey) masterKey.fill(0);
    }
  }

  async function upgradeToE2ee(userId, p, outerTx) {
    return withTransaction(db, async (tx) => {
      const active = outerTx || tx;
      const pepper = await getPepper(active);
      const upd = await execQuery(
        db,
        active,
        `UPDATE users SET salt = ?, wrapped_key = ?, kdf = '${KDF}', kdf_iter = ?, auth_hash = ?
         WHERE id = ? AND kdf = 'scrypt-legacy'`,
        [p.salt, p.wrappedKey, p.kdfIter, authHashWith(pepper, p.authKey), userId]
      );
      if (!Number(upd.rowsAffected ?? 0)) {
        throw new AppError(409, 'Conta já migrada.');
      }
      return true;
    });
  }

  return { kdfParams, register, login, changePassword, legacyLogin, upgradeToE2ee };
};