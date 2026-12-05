const test = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { E, ITER, PW, payload } = require('./helpers');
const { planMonths } = require('../public/recurrence');

// Sobe o server.js de verdade (banco temporário) e fala com ele como o navegador: só authKey e blobs cifrados.
async function startServer() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'http-'));
  const port = 20000 + Math.floor(Math.random() * 20000);
  const child = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
    env: { ...process.env, PORT: String(port), DB_FILE: path.join(dir, 'f.db') }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  await new Promise((resolve, reject) => {
    child.stdout.on('data', (d) => String(d).includes('rodando') && resolve());
    child.on('exit', (c) => reject(new Error('server saiu ' + c)));
    setTimeout(() => reject(new Error('timeout')), 8000);
  });
  const base = `http://127.0.0.1:${port}`;
  const client = () => {
    let cookie = '';
    const call = async (method, url, body) => {
      const res = await fetch(base + '/api' + url, {
        method, headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'fetch', ...(cookie && { cookie }) },
        body: body ? JSON.stringify(body) : undefined,
      });
      const set = res.headers.get('set-cookie'); if (set) cookie = set.split(';')[0];
      return { status: res.status, body: await res.json().catch(() => ({})) };
    };
    return call;
  };
  return { client, stop: () => child.kill(), base };
}

async function register(call, username) {
  const { payload: p, session } = await E.createAccount(PW, ITER);
  const nbk = await E.createNotebook(`Caderno de ${username}`, session.publicKey);
  const r = await call('POST', '/register', { username, ...p, notebook: { nameEnc: nbk.nameEnc, wrappedDek: nbk.wrappedDek } });
  return { r, session, dek: nbk.dek };
}
async function login(call, username, password = PW) {
  const p = (await call('GET', '/kdf?username=' + username)).body;
  const { kek, authKey } = await E.deriveFromPassword(password, p.salt, p.iterations);
  const r = await call('POST', '/login', { username, authKey });
  return { r, session: r.status === 200 ? await E.unlockAccount(kek, r.body) : null };
}

test('HTTP: fluxo completo E2EE (cadastro, lançamentos, recorrência, compartilhar, remover+rotacionar)', async (t) => {
  const srv = await startServer();
  t.after(srv.stop);
  const A = srv.client(), B = srv.client();

  // cadastro: a senha nunca é enviada; campos inválidos e senha em campo errado são recusados
  const bad = await A('POST', '/register', { username: 'ana', password: PW });
  assert.equal(bad.status, 400);
  const { r: reg, session: aSess } = await register(A, 'ana');
  assert.equal(reg.status, 201);
  assert.equal((await A('GET', '/me')).body.username, 'ana');

  // login em outro "navegador"
  assert.equal((await login(srv.client(), 'ana', 'senha-errada-12345')).r.status, 401);
  const re = await login(A, 'ana');
  assert.equal(re.r.status, 200);

  // caderno e lançamento
  const [nb] = (await A('GET', '/notebooks')).body;
  const dek = await E.openSealed(nb.wrappedDek, aSess.privateKey, aSess.publicKey);
  assert.equal(await E.decryptText(nb.nameEnc, dek), 'Caderno de ana');
  const data = await E.encryptJson(payload({ description: 'mercado' }), dek);
  assert.equal((await A('POST', '/transactions', { notebookId: nb.id, keyVersion: 1, date: '2026-02-31', data })).status, 400, 'data impossível');
  assert.equal((await A('POST', '/transactions', { notebookId: nb.id, keyVersion: 1, date: '2026-12-01', data: 'texto em claro' })).status, 400, 'só blob cifrado');
  assert.equal((await A('POST', '/transactions', { notebookId: nb.id, keyVersion: 7, date: '2026-12-01', data })).status, 409, 'key_version velha');
  assert.equal((await A('POST', '/transactions', { notebookId: nb.id, keyVersion: 1, date: '2026-12-01', data })).status, 201);
  const list = (await A('GET', `/transactions?month=2026-12&notebookId=${nb.id}`)).body;
  assert.equal((await E.decryptJson(list.transactions[0].data, dek)).description, 'mercado');

  // recorrência: o cliente materializa
  const rule = await A('POST', '/recurring', { notebookId: nb.id, keyVersion: 1, startDate: '2026-10-10', totalMonths: 3, data: await E.encryptJson(payload({ description: 'TV' }), dek) });
  assert.equal(rule.status, 201);
  const pend = (await A('GET', `/recurring/pending?month=2026-12&notebookId=${nb.id}`)).body.rules;
  assert.equal(pend.length, 1);
  const plan = planMonths(pend[0], '2026-12');
  const items = [{ ruleId: pend[0].id, expectedThru: null, newThru: '2026-12', transactions: await Promise.all(plan.map(async (p) => ({ date: p.date, data: await E.encryptJson(payload({ description: `TV (${p.index + 1}/3)` }), dek) }))) }];
  assert.deepEqual((await A('POST', '/recurring/materialize', { notebookId: nb.id, keyVersion: 1, items })).body, { created: 3, skipped: 0 });
  assert.deepEqual((await A('POST', '/recurring/materialize', { notebookId: nb.id, keyVersion: 1, items })).body, { created: 0, skipped: 1 });

  // compartilhar com a bia: o dono sela a DEK para a chave pública dela
  const { session: bSess } = await register(B, 'bia');
  const pk = (await A('GET', '/users/bia/public-key')).body;
  assert.equal(pk.publicKey, bSess.publicKey);
  const share = await A('POST', `/notebooks/${nb.id}/share`, { username: 'bia', keyVersion: 1, wrappedDek: await E.sealTo(pk.publicKey, dek) });
  assert.equal(share.status, 201);
  const bNb = (await B('GET', '/notebooks')).body.find((n) => n.id === nb.id);
  const bDek = await E.openSealed(bNb.wrappedDek, bSess.privateKey, bSess.publicKey);
  assert.ok(Buffer.from(bDek).equals(Buffer.from(dek)));
  assert.equal((await B('GET', `/notebooks/${nb.id}/data`)).status, 403, 'só o dono baixa o dump de rotação');

  // remover a bia: rotação feita no navegador da ana
  const dump = (await A('GET', `/notebooks/${nb.id}/data`)).body;
  const newDek = E.newDek();
  const redo = async (b) => E.aesEncrypt(await E.aesDecrypt(b, dek), newDek);
  const stay = dump.members.filter((m) => m.username !== 'bia');
  const body = {
    userId: dump.members.find((m) => m.username === 'bia').id, keyVersion: dump.keyVersion,
    nameEnc: await E.encryptText('Caderno de ana', newDek),
    wraps: await Promise.all(stay.map(async (m) => ({ userId: m.id, wrappedDek: await E.sealTo(m.publicKey, newDek) }))),
    transactions: await Promise.all(dump.transactions.map(async (x) => ({ id: x.id, data: await redo(x.data) }))),
    rules: await Promise.all(dump.rules.map(async (x) => ({ id: x.id, data: await redo(x.data) }))),
  };
  assert.equal((await B('POST', `/notebooks/${nb.id}/remove-member`, body)).status, 403, 'membro não rotaciona');
  assert.deepEqual((await A('POST', `/notebooks/${nb.id}/remove-member`, body)).body, { keyVersion: 2 });
  assert.equal((await B('GET', `/transactions?month=2026-12&notebookId=${nb.id}`)).status, 403, 'bia perdeu o acesso');
  // escrita da ana com a versão antiga é barrada; com a nova passa, e o histórico abre com a nova DEK
  assert.equal((await A('POST', '/transactions', { notebookId: nb.id, keyVersion: 1, date: '2026-12-02', data })).status, 409);
  const after = (await A('GET', `/transactions?month=2026-12&notebookId=${nb.id}`)).body;
  assert.equal(after.keyVersion, 2);
  const names = await Promise.all(after.transactions.map(async (x) => (await E.decryptJson(x.data, newDek)).description));
  assert.ok(names.includes('mercado') && names.includes('TV (3/3)'), 'histórico inteiro legível com a nova DEK');
  await assert.rejects(E.decryptJson(after.transactions[0].data, dek), 'DEK antiga não abre mais nada');
});

test('HTTP: erros não vazam stack, CSRF exige cabeçalho, JSON malformado dá 400', async (t) => {
  const srv = await startServer();
  t.after(srv.stop);
  const noHeader = await fetch(srv.base + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
  assert.equal(noHeader.status, 403);
  const broken = await fetch(srv.base + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'fetch' }, body: '{oops' });
  assert.equal(broken.status, 400);
  assert.ok(!JSON.stringify(await broken.json()).includes('node_modules'));
  assert.equal((await fetch(srv.base + '/api/notebooks', { headers: { 'X-Requested-With': 'fetch' } })).status, 401);
  for (const f of ['e2ee.js', 'recurrence.js', 'app.js']) assert.equal((await fetch(`${srv.base}/${f}`)).status, 200, f);
});
