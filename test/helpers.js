const { DatabaseSync } = require('node:sqlite');
const crypto = require('crypto');
const C = require('../crypto-utils');
const E = require('../public/e2ee');
const { openDatabase } = require('../db');
const { createRepositories } = require('../repositories');

const PW = 'senha-bem-longa-123';
const ITER = 100000; // mínimo aceito (testes rápidos); em produção são 600000
const memory = () => { const db = openDatabase(':memory:'); return { db, repos: createRepositories(db) }; };
const payload = (o = {}) => ({ type: 'expense', amount: 10, category: 'Mercado', description: 'x', ...o });

// "Navegador": cria a conta como o app.js faz (tudo cifrado no cliente) e registra no servidor.
async function signUp(repos, username, password = PW) {
  const { payload: p, session } = await E.createAccount(password, ITER);
  const nbk = await E.createNotebook(`Caderno de ${username}`, session.publicKey);
  const { userId } = repos.users.register({ username, ...p, notebook: { nameEnc: nbk.nameEnc, wrappedDek: nbk.wrappedDek } });
  return { userId, username, password, session, ...session, authKey: p.authKey, nbId: repos.notebooks.list(userId)[0].id, dek: nbk.dek };
}

// Login como o navegador faz: kdf -> derivar -> authKey -> abrir material cifrado.
async function signIn(repos, username, password = PW) {
  const p = repos.users.kdfParams(username);
  const { kek, authKey } = await E.deriveFromPassword(password, p.salt, p.iterations);
  const bundle = repos.users.login(username, authKey);
  return { userId: bundle.userId, username, session: await E.unlockAccount(kek, bundle) };
}

// DEK do caderno como o cliente a obtém (abre o selo com a chave privada).
async function dekOf(repos, client, nbId) {
  const nb = repos.notebooks.list(client.userId).find((n) => n.id === nbId);
  return E.openSealed(nb.wrappedDek, client.session.privateKey, client.session.publicKey);
}

async function addTx(repos, client, nbId, date, obj = payload()) {
  const dek = await dekOf(repos, client, nbId);
  return repos.transactions.add(nbId, client.userId, date, await E.encryptJson(obj, dek));
}

// Banco no esquema LEGADO (como o db.js antigo criava), sem notebook_id quando `withNotebookId=false`.
function buildLegacyDb(file, { withNotebookId = true } = {}) {
  const db = new DatabaseSync(file);
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, salt TEXT NOT NULL, wrapped_key TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')));
    CREATE TABLE notebooks (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, share_secret TEXT NOT NULL, wrapped_dek TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')));
    CREATE TABLE notebook_members (notebook_id INTEGER NOT NULL REFERENCES notebooks(id) ON DELETE CASCADE, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, role TEXT NOT NULL CHECK (role IN ('owner','member')), wrapped_dek TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')), PRIMARY KEY (notebook_id, user_id));
    CREATE TABLE transactions (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, ${withNotebookId ? 'notebook_id INTEGER REFERENCES notebooks(id) ON DELETE CASCADE,' : ''} date TEXT NOT NULL, data TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')));
    CREATE TABLE recurring_rules (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, notebook_id INTEGER NOT NULL REFERENCES notebooks(id) ON DELETE CASCADE, start_date TEXT NOT NULL, day_of_month INTEGER NOT NULL CHECK (day_of_month BETWEEN 1 AND 28), total_months INTEGER, generated_thru TEXT, data TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')));
  `);
  const mkUser = (name) => {
    const salt = crypto.randomBytes(16); const mk = crypto.randomBytes(32);
    const kek = C.deriveKey(PW, salt);
    const id = Number(db.prepare('INSERT INTO users (username,salt,wrapped_key) VALUES (?,?,?)').run(name, salt.toString('base64'), C.encrypt(mk, kek)).lastInsertRowid);
    return { id, salt: salt.toString('base64'), mk, kek };
  };
  const enc = (o, k) => C.encrypt(Buffer.from(JSON.stringify(o)), k);
  const ana = mkUser('ana'), bia = mkUser('bia'), caio = mkUser('caio');
  const share = crypto.randomBytes(32).toString('base64');
  const nb = Number(db.prepare('INSERT INTO notebooks (name,owner_id,share_secret,wrapped_dek) VALUES (?,?,?,?)').run('Caderno de ana', ana.id, share, C.encrypt(ana.mk, ana.kek)).lastInsertRowid);
  db.prepare('INSERT INTO notebook_members (notebook_id,user_id,role,wrapped_dek) VALUES (?,?,?,?)').run(nb, ana.id, 'owner', C.encrypt(ana.mk, C.legacyMemberKey(share, ana.salt)));
  db.prepare('INSERT INTO notebook_members (notebook_id,user_id,role,wrapped_dek) VALUES (?,?,?,?)').run(nb, bia.id, 'member', C.encrypt(ana.mk, C.legacyMemberKey(share, bia.salt)));
  const insTx = (u, nbId, date, o, key) => withNotebookId
    ? db.prepare('INSERT INTO transactions (user_id,notebook_id,date,data) VALUES (?,?,?,?)').run(u.id, nbId, date, enc(o, key))
    : db.prepare('INSERT INTO transactions (user_id,date,data) VALUES (?,?,?)').run(u.id, date, enc(o, key));
  insTx(ana, nb, '2026-11-05', payload({ description: 'com caderno' }), ana.mk);
  insTx(ana, null, '2026-11-06', payload({ description: 'sem caderno (órfã)' }), ana.mk);
  insTx(bia, nb, '2026-11-07', payload({ description: 'da bia' }), ana.mk);
  insTx(caio, null, '2026-11-08', payload({ description: 'caio sem caderno' }), caio.mk);
  db.prepare('INSERT INTO recurring_rules (user_id,notebook_id,start_date,day_of_month,total_months,generated_thru,data) VALUES (?,?,?,?,?,?,?)')
    .run(ana.id, nb, '2026-10-10', 10, 3, '2026-10', enc(payload({ description: 'parcela' }), ana.mk));
  db.close();
  return { ana, bia, caio, nb };
}

module.exports = { PW, ITER, E, C, memory, payload, signUp, signIn, dekOf, addTx, buildLegacyDb, openDatabase, createRepositories };
