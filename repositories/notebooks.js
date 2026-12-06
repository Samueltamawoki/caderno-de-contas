// repositories/notebooks.js
const { AppError, withTransaction, execQuery } = require('./common');

const SEALED = 'sealed-x25519-v1';
const sameSet = (a, b) => a.length === b.length && new Set(a).size === a.length && b.every((x) => new Set(a).has(x));

module.exports = function notebooksRepo(db) {
  async function create(userId, { nameEnc, wrappedDek }) {
    return withTransaction(db, async (tx) => {
      const ins = await execQuery(
        db,
        tx,
        'INSERT INTO notebooks (owner_id, name_enc) VALUES (?, ?)',
        [userId, nameEnc]
      );
      const id = Number(ins.lastInsertRowid);
      await execQuery(
        db,
        tx,
        'INSERT INTO notebook_members (notebook_id, user_id, role, wrapped_dek, wrap_scheme) VALUES (?, ?, ?, ?, ?)',
        [id, userId, 'owner', wrappedDek, SEALED]
      );
      return { id };
    });
  }

  async function list(userId, tx) {
    const res = await execQuery(
      db,
      tx,
      `SELECT n.id, n.owner_id, n.name_enc, n.name_legacy, n.key_version, m.role, m.wrapped_dek, m.wrap_scheme,
              (SELECT COUNT(*) FROM notebook_members m2 WHERE m2.notebook_id = n.id) AS member_count
       FROM notebooks n JOIN notebook_members m ON m.notebook_id = n.id
       WHERE m.user_id = ? ORDER BY n.id`,
      [userId]
    );
    return res.rows.map((r) => ({
      id: Number(r.id),
      ownerId: Number(r.owner_id),
      role: r.role,
      isOwner: Number(r.owner_id) === Number(userId),
      nameEnc: r.name_enc,
      nameLegacy: r.name_legacy,
      wrappedDek: r.wrapped_dek,
      wrapScheme: r.wrap_scheme,
      keyVersion: Number(r.key_version),
      memberCount: Number(r.member_count),
    }));
  }

  async function access(notebookId, userId, tx) {
    const id = Number(notebookId);
    if (!Number.isInteger(id) || id <= 0) return null;
    const res = await execQuery(
      db,
      tx,
      `SELECT n.id, n.owner_id, n.key_version, m.role
       FROM notebooks n JOIN notebook_members m ON m.notebook_id = n.id
       WHERE n.id = ? AND m.user_id = ?`,
      [id, userId]
    );
    const r = res.rows?.[0];
    return r
      ? {
        id: Number(r.id),
        ownerId: Number(r.owner_id),
        role: r.role,
        isOwner: Number(r.owner_id) === Number(userId),
        keyVersion: Number(r.key_version),
      }
      : null;
  }

  async function isMember(notebookId, userId, tx) {
    const res = await execQuery(
      db,
      tx,
      'SELECT 1 FROM notebook_members WHERE notebook_id = ? AND user_id = ?',
      [notebookId, userId]
    );
    return res.rows.length > 0;
  }

  async function members(notebookId, tx) {
    const res = await execQuery(
      db,
      tx,
      `SELECT u.id, u.username, u.public_key, m.role
       FROM notebook_members m JOIN users u ON u.id = m.user_id
       WHERE m.notebook_id = ?
       ORDER BY CASE WHEN m.role = 'owner' THEN 0 ELSE 1 END, u.username`,
      [notebookId]
    );
    return res.rows.map((m) => ({
      id: Number(m.id),
      username: m.username,
      role: m.role,
      publicKey: m.public_key,
    }));
  }

  async function publicKeyOf(username, tx) {
    const res = await execQuery(
      db,
      tx,
      'SELECT id, username, public_key FROM users WHERE username = ?',
      [username]
    );
    const u = res.rows?.[0];
    return u && u.public_key ? { id: Number(u.id), username: u.username, publicKey: u.public_key } : null;
  }

  async function share(accessInfo, targetUsername, wrappedDek) {
    if (!accessInfo.isOwner) throw new AppError(403, 'Apenas o dono pode compartilhar este caderno.');
    const targetRes = await execQuery(db, null, 'SELECT id, username, public_key FROM users WHERE username = ?', [targetUsername]);
    const target = targetRes.rows?.[0];
    if (!target) throw new AppError(404, 'Usuário não encontrado.');
    const targetId = Number(target.id);
    if (await isMember(accessInfo.id, targetId)) {
      throw new AppError(409, 'Esse usuário já tem acesso a este caderno.');
    }
    if (!target.public_key) {
      throw new AppError(409, 'Esse usuário precisa entrar uma vez para ativar a conta antes de receber cadernos.', 'TARGET_NOT_READY');
    }
    return withTransaction(db, async (tx) => {
      await execQuery(
        db,
        tx,
        'INSERT INTO notebook_members (notebook_id, user_id, role, wrapped_dek, wrap_scheme) VALUES (?, ?, ?, ?, ?)',
        [accessInfo.id, targetId, 'member', wrappedDek, SEALED]
      );
      return { id: targetId, username: target.username, role: 'member' };
    });
  }

  async function dump(accessInfo, tx) {
    const m = await members(accessInfo.id, tx);
    const txRes = await execQuery(
      db,
      tx,
      'SELECT id, user_id, date, data FROM transactions WHERE notebook_id = ? ORDER BY id',
      [accessInfo.id]
    );
    const ruleRes = await execQuery(
      db,
      tx,
      'SELECT id, user_id, start_date, day_of_month, total_months, generated_thru, data FROM recurring_rules WHERE notebook_id = ? ORDER BY id',
      [accessInfo.id]
    );
    return {
      keyVersion: accessInfo.keyVersion,
      members: m,
      transactions: txRes.rows.map((r) => ({
        id: Number(r.id),
        userId: Number(r.user_id),
        date: r.date,
        data: r.data,
      })),
      rules: ruleRes.rows.map((r) => ({
        id: Number(r.id),
        userId: Number(r.user_id),
        startDate: r.start_date,
        dayOfMonth: Number(r.day_of_month),
        totalMonths: r.total_months == null ? null : Number(r.total_months),
        generatedThru: r.generated_thru ?? null,
        data: r.data,
      })),
    };
  }

  async function rotate(accessInfo, { removeUserId = null, keyVersion, nameEnc, wraps, transactions, rules }) {
    if (!accessInfo.isOwner) throw new AppError(403, 'Apenas o dono pode rotacionar a chave.');
    if (removeUserId === accessInfo.ownerId) throw new AppError(400, 'Não é possível remover o dono do caderno.');

    return withTransaction(db, async (tx) => {
      const curRes = await execQuery(
        db,
        tx,
        `SELECT n.id, n.owner_id, n.key_version, m.role
         FROM notebooks n JOIN notebook_members m ON m.notebook_id = n.id
         WHERE n.id = ? AND m.user_id = ?`,
        [accessInfo.id, accessInfo.ownerId]
      );
      const cur = curRes.rows?.[0];
      if (!cur || Number(cur.key_version) !== keyVersion) {
        throw new AppError(409, 'O caderno mudou. Recarregue e tente de novo.', 'STALE_KEY_VERSION');
      }
      if (removeUserId !== null) {
        if (!(await isMember(accessInfo.id, removeUserId, tx))) {
          throw new AppError(404, 'Membro não encontrado.');
        }
        await execQuery(
          db,
          tx,
          'DELETE FROM notebook_members WHERE notebook_id = ? AND user_id = ?',
          [accessInfo.id, removeUserId]
        );
      }
      const keepers = await members(accessInfo.id, tx);
      if (!sameSet(keepers.map((k) => k.id), wraps.map((w) => w.userId))) {
        throw new AppError(409, 'A lista de membros mudou. Recarregue e tente de novo.', 'MEMBERS_CHANGED');
      }
      const txRowsRes = await execQuery(db, tx, 'SELECT id FROM transactions WHERE notebook_id = ? ORDER BY id', [accessInfo.id]);
      const ruleRowsRes = await execQuery(db, tx, 'SELECT id FROM recurring_rules WHERE notebook_id = ? ORDER BY id', [accessInfo.id]);
      const txIds = txRowsRes.rows.map((r) => Number(r.id));
      const ruleIds = ruleRowsRes.rows.map((r) => Number(r.id));
      if (!sameSet(txIds, transactions.map((t) => t.id)) || !sameSet(ruleIds, rules.map((r) => r.id))) {
        throw new AppError(409, 'O caderno recebeu novos lançamentos. Tente de novo.', 'DATA_CHANGED');
      }
      await execQuery(
        db,
        tx,
        'UPDATE notebooks SET name_enc = ?, name_legacy = NULL, key_version = key_version + 1 WHERE id = ?',
        [nameEnc, accessInfo.id]
      );
      for (const w of wraps) {
        await execQuery(
          db,
          tx,
          'UPDATE notebook_members SET wrapped_dek = ?, wrap_scheme = ? WHERE notebook_id = ? AND user_id = ?',
          [w.wrappedDek, SEALED, accessInfo.id, w.userId]
        );
      }
      for (const t of transactions) {
        await execQuery(
          db,
          tx,
          'UPDATE transactions SET data = ? WHERE id = ? AND notebook_id = ?',
          [t.data, t.id, accessInfo.id]
        );
      }
      for (const r of rules) {
        await execQuery(
          db,
          tx,
          'UPDATE recurring_rules SET data = ? WHERE id = ? AND notebook_id = ?',
          [r.data, r.id, accessInfo.id]
        );
      }
      return { keyVersion: keyVersion + 1 };
    });
  }

  return { create, list, access, isMember, members, publicKeyOf, share, dump, rotate };
};