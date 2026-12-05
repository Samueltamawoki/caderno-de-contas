const test = require('node:test');
const assert = require('node:assert/strict');
const { memory, signUp, addTx, payload } = require('./helpers');
const { migrate } = require('../migrations');

test('banco novo: versão 5, FKs ativas, migrate é idempotente', async () => {
  const { db } = memory();
  assert.equal(db.prepare('PRAGMA user_version').get().user_version, 5);
  assert.equal(db.prepare('PRAGMA foreign_keys').get().foreign_keys, 1);
  migrate(db); // 2ª execução: nada a fazer
  assert.equal(db.prepare('PRAGMA user_version').get().user_version, 5);
  const idx = db.prepare("SELECT name FROM sqlite_master WHERE type='index'").all().map((r) => r.name);
  for (const i of ['idx_tx_notebook_date', 'idx_tx_user_date', 'idx_rec_notebook_thru', 'idx_rec_notebook_status', 'idx_budgets_notebook_month', 'uq_members_one_owner', 'idx_members_user']) assert.ok(idx.includes(i), i);
  const cols = db.prepare('PRAGMA table_info(notebooks)').all().map((c) => c.name);
  assert.ok(!cols.includes('share_secret') && !cols.includes('wrapped_dek'), 'sem segredo/DEK duplicados em notebooks');
  assert.ok(cols.includes('key_version'));
  assert.equal(db.prepare("SELECT length(value) l FROM server_meta WHERE key='auth_pepper'").get().l, 44, 'pepper gerado na migração');
});

test('users: username único/formato, salt e wrapped_key validados', async () => {
  const { db, repos } = memory();
  await signUp(repos, 'ana');
  await assert.rejects(signUp(repos, 'ana'), /já existe/);
  const ins = db.prepare('INSERT INTO users (username,salt,wrapped_key) VALUES (?,?,?)');
  const ok = { salt: 'A'.repeat(22) + '==', wk: 'A'.repeat(80) };
  assert.throws(() => ins.run('Ana2', ok.salt, ok.wk), /CHECK/);       // maiúscula
  assert.throws(() => ins.run('ab', ok.salt, ok.wk), /CHECK/);         // curto
  assert.throws(() => ins.run('bob', 'curto', ok.wk), /CHECK/);        // salt fora do formato
  assert.throws(() => ins.run('bob', ok.salt, 'não-base64!'.padEnd(80, '!')), /CHECK/);
  assert.throws(() => ins.run('ana', ok.salt, ok.wk), /UNIQUE/);
  ins.run('bob', ok.salt, ok.wk);
});

test('cadastro cria caderno + membro owner consistentes e nome cifrado', async () => {
  const { db, repos } = memory();
  const ana = await signUp(repos, 'ana');
  const nb = db.prepare('SELECT * FROM notebooks').all();
  assert.equal(nb.length, 1);
  assert.equal(nb[0].owner_id, ana.userId);
  assert.equal(nb[0].name_legacy, null);
  assert.ok(!JSON.stringify(db.prepare('SELECT * FROM notebooks').all()).includes('Caderno de ana'), 'nome não aparece em claro');
  assert.equal(nb[0].key_version, 1);
  const m = db.prepare('SELECT * FROM notebook_members').all();
  assert.equal(m.length, 1);
  assert.deepEqual([m[0].user_id, m[0].role, m[0].wrap_scheme], [ana.userId, 'owner', 'sealed-x25519-v1']);
});

test('notebook_members: owner único, imutável e coerente com owner_id', async () => {
  const { db, repos } = memory();
  const ana = await signUp(repos, 'ana');
  const bia = await signUp(repos, 'bia');
  const nb = ana.nbId;
  const w = 'A'.repeat(124);
  const ins = db.prepare("INSERT INTO notebook_members (notebook_id,user_id,role,wrapped_dek) VALUES (?,?,?,?)");
  assert.throws(() => ins.run(nb, bia.userId, 'owner', w), /owner/);        // 2º owner
  assert.throws(() => ins.run(nb, bia.userId, 'admin', w), /CHECK/);        // role inválido
  assert.throws(() => ins.run(nb, ana.userId, 'member', w), /owner|UNIQUE|constraint/i); // dono como member
  assert.throws(() => db.prepare("DELETE FROM notebook_members WHERE notebook_id=? AND user_id=?").run(nb, ana.userId), /owner/);
  assert.throws(() => db.prepare("UPDATE notebooks SET owner_id=? WHERE id=?").run(bia.userId, nb), /imutável/);
  assert.throws(() => db.prepare("UPDATE notebook_members SET role='member' WHERE notebook_id=?").run(nb), /imutável/);
});

test('integridade referencial: CASCADE em notebook, RESTRICT em usuário dono/autor', async () => {
  const { db, repos } = memory();
  const ana = await signUp(repos, 'ana');
  const nbId = ana.nbId;
  await addTx(repos, ana, nbId, '2026-12-01');
  assert.throws(() => db.prepare('DELETE FROM users WHERE id=?').run(ana.userId), /FOREIGN KEY/);
  db.prepare('DELETE FROM notebooks WHERE id=?').run(nbId); // cascade: membros + transações
  for (const t of ['notebook_members', 'transactions']) assert.equal(db.prepare(`SELECT COUNT(*) c FROM ${t}`).get().c, 0, t);
  db.prepare('DELETE FROM users WHERE id=?').run(ana.userId); // agora liberado
  assert.throws(() => db.prepare("INSERT INTO transactions (user_id,notebook_id,date,data) VALUES (999,999,'2026-01-01',?)").run('A'.repeat(40)), /FOREIGN KEY/);
});

test('transactions.date: ISO-8601 estrito; data/ciphertext validados', async () => {
  const { db, repos } = memory();
  const ana = await signUp(repos, 'ana');
  const nb = ana.nbId;
  const ins = (d, data = 'A'.repeat(40)) => db.prepare('INSERT INTO transactions (user_id,notebook_id,date,data) VALUES (?,?,?,?)').run(ana.userId, nb, d, data);
  ins('2026-02-28');
  ins('2026-02-28', 'A'.repeat(40));
  for (const bad of ['2026-02-30', '2026-13-01', '26-01-01', '2026/01/01', '2026-1-1', '']) assert.throws(() => ins(bad), /CHECK/, bad);
  assert.throws(() => ins('2026-01-01', 'texto claro com espaço'), /CHECK/);
  assert.throws(() => ins('2026-01-01', 'AAAA'), /CHECK/);
  assert.throws(() => db.prepare('INSERT INTO transactions (user_id,date,data) VALUES (?,?,?)').run(ana.userId, '2026-01-01', 'A'.repeat(40)), /NOT NULL/);
});

test('recurring_rules: dia 1..28, total_months > 0, generated_thru YYYY-MM', async () => {
  const { db, repos } = memory();
  const ana = await signUp(repos, 'ana');
  const nb = ana.nbId;
  const ins = (day, total, thru = null) => db.prepare('INSERT INTO recurring_rules (user_id,notebook_id,start_date,day_of_month,total_months,generated_thru,data) VALUES (?,?,?,?,?,?,?)')
    .run(ana.userId, nb, '2026-01-10', day, total, thru, 'A'.repeat(40));
  ins(1, null); ins(28, 12, '2026-03');
  for (const [d, t, g] of [[0, null], [29, null], [10, 0], [10, -1], [10, 3, '2026-13'], [10, 3, '2026-3']]) assert.throws(() => ins(d, t, g), /CHECK/, `${d} ${t} ${g}`);
});

test('índices são realmente usados nas consultas principais', async () => {
  const { db } = memory();
  const plan = (sql) => db.prepare('EXPLAIN QUERY PLAN ' + sql).all().map((r) => r.detail).join(' | ');
  assert.match(plan("SELECT * FROM transactions WHERE notebook_id=1 AND date>='2026-01-01' AND date<='2026-01-31'"), /idx_tx_notebook_date/);
  assert.match(plan("SELECT * FROM transactions WHERE user_id=1 AND date>='2026-01-01'"), /idx_tx_user_date/);
  assert.match(plan("SELECT * FROM recurring_rules WHERE notebook_id=1 AND (generated_thru IS NULL OR generated_thru < '2026-01')"), /idx_rec_notebook_(thru|status)/);
  assert.match(plan("SELECT * FROM users WHERE username='ana'"), /autoindex/);
});