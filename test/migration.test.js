const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');
const { PW, ITER, E, buildLegacyDb, openDatabase, createRepositories, signIn, dekOf } = require('./helpers');

async function upgradeAccount(repos, username) {
  const r = repos.users.legacyLogin(username, PW);
  const mk = E.fromB64(r.masterKey);
  repos.users.upgradeToE2ee(r.userId, await E.rewrapForPassword(PW, mk, ITER));
  return { userId: r.userId, username, session: await E.unlockWithMasterKey(mk, r) };
}
const readNames = async (repos, c, nb, month) => {
  const dek = await dekOf(repos, c, nb);
  return Promise.all(repos.transactions.listMonthAndPrevious(nb, month).map(async (r) => (await E.decryptJson(r.data, dek)).description));
};

const tmp = () => path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'mig-')), 'financas.db');

for (const withNotebookId of [true, false]) {
  test(`legado ${withNotebookId ? 'com' : 'SEM'} transactions.notebook_id: migra, backfill, login conclui a atualização e vira E2EE`, async () => {
    const file = tmp();
    const { nb } = buildLegacyDb(file, { withNotebookId });
    const db = openDatabase(file);
    const repos = createRepositories(db);

    assert.equal(db.prepare('PRAGMA user_version').get().user_version, 5);
    assert.ok(fs.existsSync(`${file}.pre-v5.bak`) || fs.existsSync(`${file}.pre-v4.bak`) || fs.existsSync(`${file}.pre-v3.bak`), 'backup pré-migração');
    assert.equal(db.prepare('PRAGMA foreign_key_check').all().length, 0);
    assert.equal(db.prepare('SELECT COUNT(*) c FROM transactions WHERE notebook_id IS NULL').get().c, 0);
    const inNb = withNotebookId ? 3 : 2;
    assert.equal(db.prepare('SELECT COUNT(*) c FROM transactions WHERE notebook_id=?').get(nb).c, inNb);
    assert.equal(db.prepare('SELECT COUNT(*) c FROM legacy_pending_transactions').get().c, withNotebookId ? 1 : 2);
    assert.equal(db.prepare("SELECT COUNT(*) c FROM notebook_members WHERE wrap_scheme='sealed-x25519-v1'").get().c, 0);
    assert.equal(db.prepare('SELECT name_legacy FROM notebooks WHERE id=?').get(nb).name_legacy, 'Caderno de ana');

    assert.throws(() => repos.users.login('ana', 'AAAA'.repeat(11)), /incorretos/, 'conta legada não entra pelo caminho E2EE');
    const ana = await upgradeAccount(repos, 'ana');
    const m = db.prepare('SELECT user_id, role, wrap_scheme FROM notebook_members ORDER BY user_id').all();
    assert.deepEqual(m.map((r) => [r.role, r.wrap_scheme]), [['owner', 'sealed-x25519-v1'], ['member', 'legacy-share-secret']]);
    const name = db.prepare('SELECT name_enc, name_legacy FROM notebooks WHERE id=?').get(nb);
    assert.equal(name.name_legacy, null); assert.ok(name.name_enc);
    assert.equal(db.prepare('SELECT COUNT(*) c FROM legacy_notebook_keys').get().c, 1, 'ainda há membro legado');
    assert.deepEqual((await readNames(repos, ana, nb, '2026-11')).sort(), withNotebookId ? ['com caderno', 'da bia', 'sem caderno (órfã)'] : ['com caderno', 'sem caderno (órfã)']);
    assert.equal(db.prepare("SELECT kdf FROM users WHERE username='ana'").get().kdf, 'pbkdf2-sha256-v1');

    const anaAgain = await signIn(repos, 'ana');
    assert.equal(anaAgain.userId, ana.userId);
    assert.throws(() => repos.users.legacyLogin('ana', PW), /incorretos/);
    assert.throws(() => repos.users.upgradeToE2ee(ana.userId, { salt: 'A'.repeat(24), kdfIter: ITER, authKey: 'A'.repeat(44), wrappedKey: 'A'.repeat(80) }), /já migrada/);

    const bia = await upgradeAccount(repos, 'bia');
    assert.equal(db.prepare('SELECT COUNT(*) c FROM legacy_notebook_keys').get().c, 0);
    assert.equal((await readNames(repos, bia, nb, '2026-11')).length, inNb);

    const rule = repos.recurring.pending(nb, '2026-12')[0];
    assert.equal(rule.generatedThru, '2026-10');
    const dek = await dekOf(repos, ana, nb);
    const base = await E.decryptJson(rule.data, dek);
    assert.equal(base.description, 'parcela');

    const caio = await upgradeAccount(repos, 'caio');
    assert.equal(db.prepare('SELECT COUNT(*) c FROM legacy_pending_transactions').get().c, 0);
    const [cnb] = repos.notebooks.list(caio.userId);
    assert.equal(await E.decryptText(cnb.nameEnc, await dekOf(repos, caio, cnb.id)), 'Caderno de caio');
    assert.deepEqual(await readNames(repos, caio, cnb.id, '2026-11'), ['caio sem caderno']);
    assert.equal(db.prepare('SELECT COUNT(*) c FROM notebooks').get().c, withNotebookId ? 2 : 3);
    assert.equal(db.prepare('SELECT COUNT(*) c FROM legacy_pending_rules').get().c, 0);
  });
}

test('banco muito antigo (só users + transactions sem notebooks) migra sem erro', () => {
  const file = tmp();
  const raw = new DatabaseSync(file);
  raw.exec(`CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, salt TEXT NOT NULL, wrapped_key TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')));
            CREATE TABLE transactions (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, date TEXT NOT NULL, data TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')));
            INSERT INTO users (username,salt,wrapped_key) VALUES ('zed','${'A'.repeat(22)}==','${'B'.repeat(80)}');
            INSERT INTO transactions (user_id,date,data) VALUES (1,'2026-01-01','${'C'.repeat(40)}');`);
  raw.close();
  const db = openDatabase(file);
  assert.equal(db.prepare('SELECT COUNT(*) c FROM legacy_pending_transactions').get().c, 1);
  assert.equal(db.prepare('PRAGMA user_version').get().user_version, 5);
});

test('dados inválidos: migração aborta inteira e o banco fica intacto (versão 0)', () => {
  const file = tmp();
  buildLegacyDb(file);
  const raw = new DatabaseSync(file);
  raw.prepare("UPDATE transactions SET date='2026-02-30' WHERE id=1").run();
  raw.close();
  assert.throws(() => openDatabase(file), /Migração 002 abortada[\s\S]*ids: 1/);
  const check = new DatabaseSync(file);
  assert.equal(check.prepare('PRAGMA user_version').get().user_version, 0, 'versão não avançou');
  const tables = check.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map((r) => r.name);
  assert.ok(!tables.some((t) => t.startsWith('_old_')), 'sem tabelas temporárias penduradas');
  assert.equal(check.prepare('SELECT COUNT(*) c FROM transactions').get().c, 4);
});