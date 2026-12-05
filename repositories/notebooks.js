const { AppError, withTransaction } = require('./common');

const SEALED = 'sealed-x25519-v1';
const sameSet = (a, b) => a.length === b.length && new Set(a).size === a.length && b.every((x) => new Set(a).has(x));

// Cadernos E2EE: o servidor guarda só blobs (nome cifrado, DEK selada por membro). Nenhuma DEK passa por aqui.
module.exports = function notebooksRepo(db) {
  const q = {
    insertNb: db.prepare('INSERT INTO notebooks (owner_id, name_enc) VALUES (?, ?)'),
    insertMember: db.prepare('INSERT INTO notebook_members (notebook_id, user_id, role, wrapped_dek, wrap_scheme) VALUES (?, ?, ?, ?, ?)'),
    access: db.prepare(`
      SELECT n.id, n.owner_id, n.key_version, m.role
      FROM notebooks n JOIN notebook_members m ON m.notebook_id = n.id
      WHERE n.id = ? AND m.user_id = ?`),
    list: db.prepare(`
      SELECT n.id, n.owner_id, n.name_enc, n.name_legacy, n.key_version, m.role, m.wrapped_dek, m.wrap_scheme,
             (SELECT COUNT(*) FROM notebook_members m2 WHERE m2.notebook_id = n.id) AS member_count
      FROM notebooks n JOIN notebook_members m ON m.notebook_id = n.id
      WHERE m.user_id = ? ORDER BY n.id`),
    members: db.prepare(`
      SELECT u.id, u.username, u.public_key, m.role FROM notebook_members m JOIN users u ON u.id = m.user_id
      WHERE m.notebook_id = ? ORDER BY CASE WHEN m.role = 'owner' THEN 0 ELSE 1 END, u.username`),
    userByName: db.prepare('SELECT id, username, public_key FROM users WHERE username = ?'),
    isMember: db.prepare('SELECT 1 FROM notebook_members WHERE notebook_id = ? AND user_id = ?'),
    delMember: db.prepare('DELETE FROM notebook_members WHERE notebook_id = ? AND user_id = ?'),
    setWrap: db.prepare('UPDATE notebook_members SET wrapped_dek = ?, wrap_scheme = ? WHERE notebook_id = ? AND user_id = ?'),
    rotateNb: db.prepare('UPDATE notebooks SET name_enc = ?, name_legacy = NULL, key_version = key_version + 1 WHERE id = ?'),
    txRows: db.prepare('SELECT id, user_id, date, data FROM transactions WHERE notebook_id = ? ORDER BY id'),
    setTx: db.prepare('UPDATE transactions SET data = ? WHERE id = ? AND notebook_id = ?'),
    ruleRows: db.prepare('SELECT id, user_id, start_date, day_of_month, total_months, generated_thru, data FROM recurring_rules WHERE notebook_id = ? ORDER BY id'),
    setRule: db.prepare('UPDATE recurring_rules SET data = ? WHERE id = ? AND notebook_id = ?'),
  };

  // Cria caderno + membro owner (mesma transação).
  function create(userId, { nameEnc, wrappedDek }) {
    return withTransaction(db, () => {
      const id = Number(q.insertNb.run(userId, nameEnc).lastInsertRowid);
      q.insertMember.run(id, userId, 'owner', wrappedDek, SEALED);
      return { id };
    });
  }

  const list = (userId) => q.list.all(userId).map((r) => ({
    id: r.id, ownerId: r.owner_id, role: r.role, isOwner: r.owner_id === userId,
    nameEnc: r.name_enc, nameLegacy: r.name_legacy, wrappedDek: r.wrapped_dek, wrapScheme: r.wrap_scheme,
    keyVersion: r.key_version, memberCount: r.member_count,
  }));

  // null se não for membro.
  function access(notebookId, userId) {
    const id = Number(notebookId);
    if (!Number.isInteger(id) || id <= 0) return null;
    const r = q.access.get(id, userId);
    return r ? { id: r.id, ownerId: r.owner_id, role: r.role, isOwner: r.owner_id === userId, keyVersion: r.key_version } : null;
  }

  const isMember = (notebookId, userId) => !!q.isMember.get(notebookId, userId);
  const members = (notebookId) => q.members.all(notebookId).map((m) => ({ id: m.id, username: m.username, role: m.role, publicKey: m.public_key }));
  const publicKeyOf = (username) => {
    const u = q.userByName.get(username);
    return u && u.public_key ? { id: u.id, username: u.username, publicKey: u.public_key } : null;
  };

  // `wrappedDek` já vem selado pelo cliente para a chave pública do alvo.
  function share(access, targetUsername, wrappedDek) {
    if (!access.isOwner) throw new AppError(403, 'Apenas o dono pode compartilhar este caderno.');
    const target = q.userByName.get(targetUsername);
    if (!target) throw new AppError(404, 'Usuário não encontrado.');
    if (q.isMember.get(access.id, target.id)) throw new AppError(409, 'Esse usuário já tem acesso a este caderno.');
    if (!target.public_key) {
      throw new AppError(409, 'Esse usuário precisa entrar uma vez para ativar a conta antes de receber cadernos.', 'TARGET_NOT_READY');
    }
    return withTransaction(db, () => {
      q.insertMember.run(access.id, target.id, 'member', wrappedDek, SEALED);
      return { id: target.id, username: target.username, role: 'member' };
    });
  }

  // Tudo que o cliente precisa para re-cifrar o caderno (rotação) ou exportar um backup.
  function dump(access) {
    return {
      keyVersion: access.keyVersion,
      members: members(access.id),
      transactions: q.txRows.all(access.id).map((r) => ({ id: r.id, userId: r.user_id, date: r.date, data: r.data })),
      rules: q.ruleRows.all(access.id).map((r) => ({
        id: r.id, userId: r.user_id, startDate: r.start_date, dayOfMonth: r.day_of_month,
        totalMonths: r.total_months, generatedThru: r.generated_thru, data: r.data,
      })),
    };
  }

  // Rotação atômica (opcionalmente removendo um membro). O CLIENTE do dono gerou a nova DEK, re-cifrou
  // nome/transações/regras e selou a nova DEK para cada membro que fica. O servidor só confere a
  // COMPLETUDE (mesmos membros, mesmos ids) e troca tudo numa transação; qualquer divergência = rollback.
  function rotate(access, { removeUserId = null, keyVersion, nameEnc, wraps, transactions, rules }) {
    if (!access.isOwner) throw new AppError(403, 'Apenas o dono pode rotacionar a chave.');
    if (removeUserId === access.ownerId) throw new AppError(400, 'Não é possível remover o dono do caderno.');
    return withTransaction(db, () => {
      const cur = q.access.get(access.id, access.ownerId);
      if (!cur || cur.key_version !== keyVersion) throw new AppError(409, 'O caderno mudou. Recarregue e tente de novo.', 'STALE_KEY_VERSION');
      if (removeUserId !== null) {
        if (!q.isMember.get(access.id, removeUserId)) throw new AppError(404, 'Membro não encontrado.');
        q.delMember.run(access.id, removeUserId);
      }
      const keepers = q.members.all(access.id);
      if (!sameSet(keepers.map((k) => k.id), wraps.map((w) => w.userId))) {
        throw new AppError(409, 'A lista de membros mudou. Recarregue e tente de novo.', 'MEMBERS_CHANGED');
      }
      const txIds = q.txRows.all(access.id).map((r) => r.id);
      const ruleIds = q.ruleRows.all(access.id).map((r) => r.id);
      if (!sameSet(txIds, transactions.map((t) => t.id)) || !sameSet(ruleIds, rules.map((r) => r.id))) {
        throw new AppError(409, 'O caderno recebeu novos lançamentos. Tente de novo.', 'DATA_CHANGED');
      }
      q.rotateNb.run(nameEnc, access.id);
      for (const w of wraps) q.setWrap.run(w.wrappedDek, SEALED, access.id, w.userId);
      for (const t of transactions) q.setTx.run(t.data, t.id, access.id);
      for (const r of rules) q.setRule.run(r.data, r.id, access.id);
      return { keyVersion: keyVersion + 1 };
    });
  }

  return { create, list, access, isMember, members, publicKeyOf, share, dump, rotate };
};
