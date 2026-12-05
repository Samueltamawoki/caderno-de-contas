const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const { PW, ITER, E, C, memory, payload, signUp, signIn, dekOf, addTx } = require('./helpers');

test('AES-GCM do cliente: IV novo a cada chamada, chave errada e adulteração falham', async () => {
  const key = crypto.randomBytes(32);
  const a = await E.encryptJson({ x: 1 }, key);
  const b = await E.encryptJson({ x: 1 }, key);
  assert.notEqual(a, b);
  assert.deepEqual(await E.decryptJson(a, key), { x: 1 });
  await assert.rejects(E.decryptJson(a, crypto.randomBytes(32)));
  const t = Buffer.from(a, 'base64'); t[t.length - 1] ^= 1;
  await assert.rejects(E.decryptJson(t.toString('base64'), key));
});

test('interoperabilidade: o cliente abre o que o esquema v2 do servidor cifrou, e vice-versa', async () => {
  const u = C.newUserKeys(PW);
  const dek = crypto.randomBytes(32);
  const mk = await E.aesDecrypt(u.wrappedKey, u.kek);
  const s = await E.unlockWithMasterKey(mk, { publicKey: u.publicKey, wrappedPrivateKey: u.wrappedPrivateKey });
  assert.ok(Buffer.from(await E.openSealed(C.sealTo(u.publicKey, dek), s.privateKey, s.publicKey)).equals(dek));
  const { payload: p, session } = await E.createAccount(PW, ITER);
  const priv = C.unlockPrivateKey(Buffer.from(session.masterKey), p.publicKey, p.wrappedPrivateKey);
  assert.ok(C.openSealed(await E.sealTo(p.publicKey, dek), priv, p.publicKey).equals(dek));
  assert.deepEqual(JSON.parse(C.decrypt(await E.encryptJson({ a: 1 }, dek), dek)), { a: 1 });
});

test('cadastro/login: o servidor só recebe authKey e blobs — nunca a senha nem chave em claro', async () => {
  const { db, repos } = memory();
  const ana = await signUp(repos, 'ana');
  const dump = JSON.stringify([db.prepare('SELECT * FROM users').all(), db.prepare('SELECT * FROM notebooks').all(), db.prepare('SELECT * FROM notebook_members').all()]);
  assert.ok(!dump.includes(PW));
  assert.ok(!dump.includes(Buffer.from(ana.dek).toString('base64')), 'DEK nunca aparece no banco');
  assert.ok(!dump.includes(Buffer.from(ana.session.masterKey).toString('base64')), 'MK nunca aparece no banco');
  assert.ok(!dump.includes(ana.authKey), 'só o HMAC da authKey é guardado');
  assert.ok(!dump.includes('Caderno de ana'));
  const again = await signIn(repos, 'ana');
  assert.equal(again.userId, ana.userId);
  assert.ok(Buffer.from(await dekOf(repos, again, ana.nbId)).equals(ana.dek));
  await assert.rejects(signIn(repos, 'ana', 'senha-errada-12345'), /incorretos/);
  await assert.rejects(signIn(repos, 'ninguem'), /incorretos/);
  assert.throws(() => repos.users.register({ ...db.prepare('SELECT 1').get(), username: 'ana' }), /existe|undefined|Cannot|TypeError/);
});

test('kdfParams: usuário inexistente recebe salt falso estável (sem enumeração de contas)', async () => {
  const { repos } = memory();
  await signUp(repos, 'ana');
  const a = repos.users.kdfParams('fantasma'); const b = repos.users.kdfParams('fantasma');
  assert.deepEqual(a, b);
  assert.equal(a.salt.length, 24);
  assert.equal(a.iterations, E.DEFAULT_ITERATIONS);
  assert.notEqual(repos.users.kdfParams('outro').salt, a.salt);
});

test('compartilhar: o dono sela a DEK para a chave pública do alvo; o servidor não consegue abrir', async () => {
  const { db, repos } = memory();
  const ana = await signUp(repos, 'ana'); const bia = await signUp(repos, 'bia');
  const access = repos.notebooks.access(ana.nbId, ana.userId);
  const tx = await addTx(repos, ana, ana.nbId, '2026-12-01', payload({ description: 'segredo' }));
  const pk = repos.notebooks.publicKeyOf('bia');
  repos.notebooks.share(access, 'bia', await E.sealTo(pk.publicKey, ana.dek));
  const dekBia = await dekOf(repos, bia, ana.nbId);
  assert.ok(Buffer.from(dekBia).equals(ana.dek));
  const row = repos.transactions.listMonthAndPrevious(ana.nbId, '2026-12').find((r) => r.id === tx.id);
  assert.equal((await E.decryptJson(row.data, dekBia)).description, 'segredo');
  assert.throws(() => repos.notebooks.share(access, 'bia', 'A'.repeat(124)), /já tem acesso/);
  assert.throws(() => repos.notebooks.share(repos.notebooks.access(ana.nbId, bia.userId), 'ana', 'A'.repeat(124)), /dono/);
  assert.ok(!JSON.stringify(db.prepare('SELECT * FROM transactions').all()).includes('segredo'));
});

// Rotação como o app.js faz: o dono gera a nova DEK, re-cifra tudo e sela só para quem fica.
async function rotateAsOwner(repos, owner, nbId, removeUserId, { tamper } = {}) {
  const access = repos.notebooks.access(nbId, owner.userId);
  const dump = repos.notebooks.dump(access);
  const oldDek = await dekOf(repos, owner, nbId);
  const newDek = E.newDek();
  const redo = async (b) => E.aesEncrypt(await E.aesDecrypt(b, oldDek), newDek);
  const stay = dump.members.filter((m) => m.id !== removeUserId);
  const body = {
    removeUserId, keyVersion: dump.keyVersion,
    nameEnc: await E.encryptText('Caderno', newDek),
    wraps: await Promise.all(stay.map(async (m) => ({ userId: m.id, wrappedDek: await E.sealTo(m.publicKey, newDek) }))),
    transactions: await Promise.all(dump.transactions.map(async (t) => ({ id: t.id, data: await redo(t.data) }))),
    rules: await Promise.all(dump.rules.map(async (r) => ({ id: r.id, data: await redo(r.data) }))),
  };
  if (tamper) tamper(body);
  return { result: () => repos.notebooks.rotate(access, body), newDek, oldDek };
}

test('remover membro rotaciona a DEK: histórico re-cifrado, novo dado ilegível para o removido', async () => {
  const { db, repos } = memory();
  const ana = await signUp(repos, 'ana'); const bia = await signUp(repos, 'bia'); const caio = await signUp(repos, 'caio');
  const acc = repos.notebooks.access(ana.nbId, ana.userId);
  for (const u of ['bia', 'caio']) repos.notebooks.share(acc, u, await E.sealTo(repos.notebooks.publicKeyOf(u).publicKey, ana.dek));
  await addTx(repos, ana, ana.nbId, '2026-12-01', payload({ description: 'antigo' }));
  const biaOldDek = await dekOf(repos, bia, ana.nbId);

  const { result, newDek } = await rotateAsOwner(repos, ana, ana.nbId, bia.userId);
  assert.deepEqual(result(), { keyVersion: 2 });

  assert.equal(repos.notebooks.access(ana.nbId, bia.userId), null, 'bia perdeu o acesso');
  assert.equal(repos.notebooks.members(ana.nbId).length, 2);
  // quem ficou abre com a nova DEK; histórico continua legível
  assert.ok(Buffer.from(await dekOf(repos, caio, ana.nbId)).equals(newDek));
  const rows = repos.transactions.listMonthAndPrevious(ana.nbId, '2026-12');
  assert.equal((await E.decryptJson(rows[0].data, newDek)).description, 'antigo');
  // a DEK que a bia guardou não abre mais nada do banco (nem o histórico, nem o novo)
  await assert.rejects(E.decryptJson(rows[0].data, biaOldDek));
  await addTx(repos, ana, ana.nbId, '2026-12-02', payload({ description: 'novo' }));
  for (const r of db.prepare('SELECT data FROM transactions').all()) await assert.rejects(E.decryptJson(r.data, biaOldDek));
  assert.equal(db.prepare('SELECT key_version k FROM notebooks WHERE id=?').get(ana.nbId).k, 2);
});

test('rotação é atômica e confere completude: wraps/ids faltando ou versão velha => rollback', async () => {
  const { db, repos } = memory();
  const ana = await signUp(repos, 'ana'); const bia = await signUp(repos, 'bia'); const caio = await signUp(repos, 'caio');
  const acc = repos.notebooks.access(ana.nbId, ana.userId);
  for (const u of ['bia', 'caio']) repos.notebooks.share(acc, u, await E.sealTo(repos.notebooks.publicKeyOf(u).publicKey, ana.dek));
  await addTx(repos, ana, ana.nbId, '2026-12-01'); await addTx(repos, ana, ana.nbId, '2026-12-02');
  const before = JSON.stringify([db.prepare('SELECT * FROM transactions').all(), db.prepare('SELECT * FROM notebook_members').all(), db.prepare('SELECT * FROM notebooks').all()]);
  const same = () => JSON.stringify([db.prepare('SELECT * FROM transactions').all(), db.prepare('SELECT * FROM notebook_members').all(), db.prepare('SELECT * FROM notebooks').all()]) === before;

  const cases = {
    'sem wrap para quem fica': [(b) => { b.wraps.pop(); }, /membros mudou/],
    'transação omitida (ficaria na DEK antiga)': [(b) => { b.transactions.pop(); }, /novos lançamentos/],
    'versão de chave velha': [(b) => { b.keyVersion = 99; }, /mudou/],
  };
  for (const [name, [tamper, re]] of Object.entries(cases)) {
    const { result } = await rotateAsOwner(repos, ana, ana.nbId, bia.userId, { tamper });
    assert.throws(result, re, name);
    assert.ok(same(), `${name}: nada deve ter mudado`);
  }
  assert.throws(() => repos.notebooks.rotate(repos.notebooks.access(ana.nbId, caio.userId), { removeUserId: bia.userId }), /dono/);
  const { result } = await rotateAsOwner(repos, ana, ana.nbId, ana.userId);
  assert.throws(result, /dono do caderno/);
});

test('contas sem chave pública (legado não migrado) não podem receber caderno', async () => {
  const { db, repos } = memory();
  const ana = await signUp(repos, 'ana');
  assert.equal(repos.notebooks.publicKeyOf('zzz'), null);
  db.prepare("INSERT INTO users (username,salt,wrapped_key) VALUES ('velho',?,?)").run('A'.repeat(22) + '==', 'B'.repeat(80));
  assert.equal(repos.notebooks.publicKeyOf('velho'), null);
  assert.throws(() => repos.notebooks.share(repos.notebooks.access(ana.nbId, ana.userId), 'velho', 'A'.repeat(124)), /entrar uma vez/);
});
