const test = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { E, ITER, PW, payload, memory, signUp, dekOf, addTx } = require('./helpers');

async function startServer() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'p1-'));
  const port = 20000 + Math.floor(Math.random() * 20000);
  const dbFile = path.join(dir, 'f.db');
  const child = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
    env: { ...process.env, PORT: String(port), DB_FILE: dbFile },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  await new Promise((resolve, reject) => {
    child.stdout.on('data', (d) => String(d).includes('rodando') && resolve());
    child.on('exit', (c) => reject(new Error('server saiu ' + c)));
    setTimeout(() => reject(new Error('timeout')), 8000);
  });
  const base = `http://127.0.0.1:${port}`;
  const makeClient = () => {
    let cookie = '';
    const call = async (method, url, body) => {
      const res = await fetch(base + '/api' + url, {
        method,
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'fetch', ...(cookie && { cookie }) },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const set = res.headers.get('set-cookie');
      if (set) cookie = set.split(';')[0];
      return { status: res.status, body: await res.json().catch(() => ({})) };
    };
    return call;
  };
  return { makeClient, dbFile, stop: () => new Promise((r) => { child.kill(); child.once('exit', r); }) };
}

test('Fase 1: validação estrita de data (2026-02-31 -> 400) e troca de senha preservando dados', async (t) => {
  const srv = await startServer();
  t.after(srv.stop);
  const call = srv.makeClient();

  const { session } = await (async () => {
    const { payload: p, session: s } = await E.createAccount(PW, ITER);
    const nbk = await E.createNotebook('Caderno de ana', s.publicKey);
    const r = await call('POST', '/register', { username: 'ana', ...p, notebook: { nameEnc: nbk.nameEnc, wrappedDek: nbk.wrappedDek } });
    assert.equal(r.status, 201);
    return { session: s, dek: nbk.dek };
  })();

  const [nb] = (await call('GET', '/notebooks')).body;
  const dek = await E.openSealed(nb.wrappedDek, session.privateKey, session.publicKey);
  const encTx = await E.encryptJson(payload({ description: 'antes da troca' }), dek);

  const badDate = await call('POST', '/transactions', { notebookId: nb.id, keyVersion: 1, date: '2026-02-31', data: encTx });
  assert.equal(badDate.status, 400);

  const okTx = await call('POST', '/transactions', { notebookId: nb.id, keyVersion: 1, date: '2026-02-28', data: encTx });
  assert.equal(okTx.status, 201);

  const nextPw = 'nova-senha-bem-segura-456';
  const kdf = (await call('GET', '/kdf?username=ana')).body;
  const { authKey: currentAuthKey } = await E.deriveFromPassword(PW, kdf.salt, kdf.iterations);
  const rewrapped = await E.rewrapForPassword(nextPw, session.masterKey, ITER);
  const ch = await call('POST', '/change-password', { currentAuthKey, ...rewrapped });
  assert.equal(ch.status, 200);

  const fresh = srv.makeClient();
  const kdfAfter = (await fresh('GET', '/kdf?username=ana')).body;
  const oldDerived = await E.deriveFromPassword(PW, kdfAfter.salt, kdfAfter.iterations);
  assert.equal((await fresh('POST', '/login', { username: 'ana', authKey: oldDerived.authKey })).status, 401);

  const newDerived = await E.deriveFromPassword(nextPw, kdfAfter.salt, kdfAfter.iterations);
  const loginNew = await fresh('POST', '/login', { username: 'ana', authKey: newDerived.authKey });
  assert.equal(loginNew.status, 200);
  const unlocked = await E.unlockAccount(newDerived.kek, loginNew.body);
  const nbAfter = (await fresh('GET', '/notebooks')).body[0];
  const dekAfter = await E.openSealed(nbAfter.wrappedDek, unlocked.privateKey, unlocked.publicKey);
  const txs = (await fresh('GET', `/transactions?month=2026-02&notebookId=${nbAfter.id}`)).body.transactions;
  assert.equal((await E.decryptJson(txs[0].data, dekAfter)).description, 'antes da troca');
});

test('Fase 1: sessão persiste em SQLite após reiniciar o servidor', async (t) => {
  const srv1 = await startServer();
  const call1 = srv1.makeClient();
  const { payload: p, session } = await E.createAccount(PW, ITER);
  const nbk = await E.createNotebook('Caderno persistente', session.publicKey);
  await call1('POST', '/register', { username: 'ana', ...p, notebook: { nameEnc: nbk.nameEnc, wrappedDek: nbk.wrappedDek } });
  assert.equal((await call1('GET', '/me')).status, 200);
  await srv1.stop();

  const port2 = 20000 + Math.floor(Math.random() * 20000);
  const child2 = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
    env: { ...process.env, PORT: String(port2), DB_FILE: srv1.dbFile },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  t.after(() => child2.kill());
  await new Promise((resolve, reject) => {
    child2.stdout.on('data', (d) => String(d).includes('rodando') && resolve());
    child2.on('exit', (c) => reject(new Error('server2 saiu ' + c)));
    setTimeout(() => reject(new Error('timeout')), 8000);
  });

  const { openDatabase } = require('../db');
  const { createRepositories } = require('../repositories');
  const db = openDatabase(srv1.dbFile);
  const repos = createRepositories(db);
  assert.equal(db.prepare('PRAGMA user_version').get().user_version, 5);
  assert.equal(db.prepare('SELECT COUNT(*) c FROM sessions').get().c, 1);
  assert.equal(repos.sessions.findValid('token-inexistente'), null);
});

test('Fase 1: rotação de DEK em transação revoga acesso do membro removido', async () => {
  const { repos } = memory();
  const ana = await signUp(repos, 'ana');
  const bia = await signUp(repos, 'bia');
  const acc = repos.notebooks.access(ana.nbId, ana.userId);
  repos.notebooks.share(acc, 'bia', await E.sealTo(repos.notebooks.publicKeyOf('bia').publicKey, ana.dek));
  await addTx(repos, ana, ana.nbId, '2026-12-05', payload({ description: 'item' }));
  const biaOldDek = await dekOf(repos, bia, ana.nbId);

  const dump = repos.notebooks.dump(acc);
  const newDek = E.newDek();
  const redo = async (b) => E.aesEncrypt(await E.aesDecrypt(b, ana.dek), newDek);
  const stay = dump.members.filter((m) => m.id !== bia.userId);
  const res = repos.notebooks.rotate(acc, {
    removeUserId: bia.userId,
    keyVersion: dump.keyVersion,
    nameEnc: await E.encryptText('Caderno de ana', newDek),
    wraps: await Promise.all(stay.map(async (m) => ({ userId: m.id, wrappedDek: await E.sealTo(m.publicKey, newDek) }))),
    transactions: await Promise.all(dump.transactions.map(async (x) => ({ id: x.id, data: await redo(x.data) }))),
    rules: [],
  });
  assert.deepEqual(res, { keyVersion: 2 });
  assert.equal(repos.notebooks.access(ana.nbId, bia.userId), null);
  assert.equal(repos.notebooks.list(bia.userId).find((n) => n.id === ana.nbId), undefined);
  const rows = repos.transactions.listMonthAndPrevious(ana.nbId, '2026-12');
  await assert.rejects(E.decryptJson(rows[0].data, biaOldDek));
});