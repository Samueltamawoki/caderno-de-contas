const express = require('express');
const crypto = require('crypto');
const path = require('path');
const { openDatabase } = require('./db');
const { createRepositories, AppError } = require('./repositories');
const v = require('./validators');

const db = openDatabase(process.env.DB_FILE || undefined);
const repos = createRepositories(db);

const PORT = process.env.PORT || 3000;
const PROD = process.env.NODE_ENV === 'production';
const SESSION_MS = 2 * 60 * 60 * 1000;
const MAX_LOGIN_ATTEMPTS = 8;
const LOGIN_WINDOW_MS = 10 * 60_000;

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '8mb' }));

app.use((req, res, next) => {
  res.set({
    'Content-Security-Policy': "default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-store',
    ...(PROD && { 'Strict-Transport-Security': 'max-age=31536000' }),
  });
  next();
});

app.use('/api', (req, res, next) => {
  if (req.method !== 'GET' && req.get('X-Requested-With') !== 'fetch') {
    return res.status(403).json({ error: 'Requisição inválida.' });
  }
  next();
});

function parseCookies(req) {
  return Object.fromEntries(
    (req.headers.cookie || '').split(';').map((c) => c.trim().split('=')).filter((p) => p[0])
  );
}

function setSessionCookie(res, sid) {
  res.cookie('sid', sid, { httpOnly: true, sameSite: 'strict', secure: PROD, maxAge: SESSION_MS, path: '/' });
}

function startSession(res, actor, extra = {}) {
  const sid = crypto.randomBytes(32).toString('hex');
  repos.sessions.create(sid, {
    userId: actor.userId,
    username: actor.username,
    legacyUpgrade: Boolean(extra.legacyUpgrade),
    ttlMs: SESSION_MS,
  });
  setSessionCookie(res, sid);
  return sid;
}

function clearSession(sid) {
  repos.sessions.destroy(sid);
}

function auth(req, res, next) {
  const sid = parseCookies(req).sid;
  const s = repos.sessions.findValid(sid);
  if (!s) {
    clearSession(sid);
    return res.status(401).json({ error: 'Sessão expirada. Entre novamente.' });
  }
  req.session = s;
  req.sid = sid;
  next();
}

setInterval(() => {
  try {
    repos.sessions.cleanupExpired();
  } catch (e) {
    console.error(e);
  }
}, 60_000).unref();

function limitLogin(req, res, next) {
  const st = repos.sessions.checkRateLimit(req.ip, { maxAttempts: MAX_LOGIN_ATTEMPTS });
  if (st.blocked) {
    return res.status(429).json({ error: 'Muitas tentativas. Aguarde alguns minutos.' });
  }
  req.fail = () => repos.sessions.recordFailedAttempt(st.ip, { windowMs: LOGIN_WINDOW_MS });
  next();
}

const denied = () => new AppError(403, 'Acesso negado ao caderno.');
function member(req, notebookId, keyVersion) {
  const a = repos.notebooks.access(notebookId, req.session.userId);
  if (!a) throw denied();
  if (keyVersion !== undefined && Number(keyVersion) !== a.keyVersion) {
    throw new AppError(409, 'A chave do caderno mudou. Recarregue a página.', 'STALE_KEY_VERSION');
  }
  return a;
}

// ---------- Autenticação ----------
app.get('/api/kdf', (req, res) => {
  res.json(repos.users.kdfParams(v.username(String(req.query.username || ''), false)));
});

app.post('/api/register', limitLogin, (req, res) => {
  const b = req.body || {};
  const username = v.username(b.username);
  const payload = {
    username,
    salt: v.blob(b.salt, 'salt', { len: 24 }),
    kdfIter: v.int(b.kdfIter, 'kdfIter', 100000, 5000000),
    authKey: v.blob(b.authKey, 'authKey', { len: 44 }),
    wrappedKey: v.blob(b.wrappedKey, 'wrappedKey', { len: 80 }),
    publicKey: v.blob(b.publicKey, 'publicKey', { len: 44 }),
    wrappedPrivateKey: v.blob(b.wrappedPrivateKey, 'wrappedPrivateKey', { len: 80 }),
    notebook: v.notebookBlobs(b.notebook),
  };
  const sid = crypto.randomBytes(32).toString('hex');
  repos.withTransaction(() => {
    const user = repos.users.register(payload);
    repos.sessions.create(sid, {
      userId: user.userId,
      username: user.username,
      legacyUpgrade: false,
      ttlMs: SESSION_MS,
    });
  });
  setSessionCookie(res, sid);
  res.status(201).json({ username });
});

app.post('/api/login', limitLogin, (req, res) => {
  const username = v.username(req.body?.username, false);
  const authKey = v.blob(req.body?.authKey, 'authKey', { len: 44 });
  try {
    const bundle = repos.users.login(username, authKey);
    startSession(res, bundle);
    res.json(bundle);
  } catch (e) {
    if (e instanceof AppError && e.status === 401) req.fail();
    throw e;
  }
});

app.post('/api/login-legacy', limitLogin, (req, res) => {
  const username = v.username(req.body?.username, false);
  const password = String(req.body?.password || '');
  try {
    const out = repos.users.legacyLogin(username, password);
    startSession(res, out, { legacyUpgrade: true });
    res.json(out);
  } catch (e) {
    if (e instanceof AppError && e.status === 401) req.fail();
    throw e;
  }
});

app.post('/api/upgrade-e2ee', auth, (req, res) => {
  if (!req.session.legacyUpgrade) throw new AppError(403, 'Operação não permitida.');
  const b = req.body || {};
  const payload = {
    salt: v.blob(b.salt, 'salt', { len: 24 }),
    kdfIter: v.int(b.kdfIter, 'kdfIter', 100000, 5000000),
    authKey: v.blob(b.authKey, 'authKey', { len: 44 }),
    wrappedKey: v.blob(b.wrappedKey, 'wrappedKey', { len: 80 }),
  };
  repos.withTransaction(() => {
    repos.users.upgradeToE2ee(req.session.userId, payload);
    repos.sessions.setLegacyUpgrade(req.session.tokenHash, false);
  });
  req.session.legacyUpgrade = false;
  res.json({ ok: true });
});

app.post('/api/change-password', auth, (req, res) => {
  const payload = v.changePasswordPayload(req.body);
  const nextSid = crypto.randomBytes(32).toString('hex');
  repos.withTransaction(() => {
    const actor = repos.users.changePassword(req.session.userId, payload);
    repos.sessions.rotateAfterPasswordChange(actor.userId, req.session.tokenHash, {
      sid: nextSid,
      username: actor.username,
      ttlMs: SESSION_MS,
    });
  });
  setSessionCookie(res, nextSid);
  res.json({ ok: true });
});

app.post('/api/logout', auth, (req, res) => {
  clearSession(req.sid);
  res.clearCookie('sid', { httpOnly: true, sameSite: 'strict', secure: PROD, path: '/' });
  res.json({ ok: true });
});

app.get('/api/me', auth, (req, res) => res.json({ username: req.session.username }));

app.get('/api/users/:username/public-key', auth, (req, res) => {
  const k = repos.notebooks.publicKeyOf(v.username(req.params.username, false));
  if (!k) throw new AppError(404, 'Usuário não encontrado (ou ainda não ativou a conta).');
  res.json(k);
});

// ---------- Cadernos e compartilhamento ----------
app.get('/api/notebooks', auth, (req, res) => res.json(repos.notebooks.list(req.session.userId)));

app.post('/api/notebooks', auth, (req, res) => {
  res.status(201).json(repos.notebooks.create(req.session.userId, v.notebookBlobs(req.body)));
});

app.get('/api/notebooks/:id/members', auth, (req, res) => {
  const a = repos.notebooks.access(req.params.id, req.session.userId);
  if (!a) return res.status(404).json({ error: 'Caderno não encontrado.' });
  res.json({
    notebookId: a.id,
    isOwner: a.isOwner,
    keyVersion: a.keyVersion,
    members: repos.notebooks.members(a.id).map(({ publicKey, ...m }) => m),
  });
});

app.post('/api/notebooks/:id/share', auth, (req, res) => {
  const a = member(req, req.params.id, req.body?.keyVersion);
  const target = v.username(req.body?.username, false);
  if (target === req.session.username) throw new AppError(400, 'Informe o usuário com quem deseja compartilhar.');
  res.status(201).json(repos.notebooks.share(a, target, v.blob(req.body?.wrappedDek, 'wrappedDek', { len: 124 })));
});

app.get('/api/notebooks/:id/data', auth, (req, res) => {
  const a = member(req, req.params.id);
  if (!a.isOwner) throw new AppError(403, 'Apenas o dono pode fazer isso.');
  res.json(repos.notebooks.dump(a));
});

app.post('/api/notebooks/:id/remove-member', auth, (req, res) => {
  const a = member(req, req.params.id);
  const b = req.body || {};
  res.json(repos.notebooks.rotate(a, {
    removeUserId: v.int(b.userId, 'userId', 1, Number.MAX_SAFE_INTEGER),
    keyVersion: v.int(b.keyVersion, 'keyVersion', 1, 1e9),
    nameEnc: v.blob(b.nameEnc, 'nameEnc', { min: 40, max: 400 }),
    wraps: v.list(b.wraps, 'wraps', 1000).map((w) => ({
      userId: v.int(w.userId, 'userId', 1, Number.MAX_SAFE_INTEGER),
      wrappedDek: v.blob(w.wrappedDek, 'wrappedDek', { len: 124 }),
    })),
    transactions: v.list(b.transactions, 'transactions', 500000).map((t) => ({
      id: v.int(t.id, 'id', 1, Number.MAX_SAFE_INTEGER),
      data: v.data(t.data),
    })),
    rules: v.list(b.rules, 'rules', 100000).map((r) => ({
      id: v.int(r.id, 'id', 1, Number.MAX_SAFE_INTEGER),
      data: v.data(r.data),
    })),
  }));
});

// ---------- Transações ----------
app.get('/api/transactions', auth, (req, res) => {
  const month = v.yearMonth(req.query.month);
  const a = member(req, req.query.notebookId);
  res.json({ keyVersion: a.keyVersion, transactions: repos.transactions.listMonthAndPrevious(a.id, month) });
});

app.post('/api/transactions', auth, (req, res) => {
  const a = member(req, req.body?.notebookId, req.body?.keyVersion);
  const out = repos.transactions.add(a.id, req.session.userId, v.date(req.body?.date), v.data(req.body?.data));
  res.status(201).json(out);
});

app.put('/api/transactions/:id', auth, (req, res) => {
  const txId = v.int(req.params.id, 'id', 1, Number.MAX_SAFE_INTEGER);
  const nbId = repos.transactions.findNotebookId(txId);
  if (nbId === null) return res.status(404).json({ error: 'Lançamento não encontrado.' });
  const a = member(req, nbId, req.body?.keyVersion);
  const ok = repos.transactions.update(txId, a.id, v.date(req.body?.date), v.data(req.body?.data));
  res.status(ok ? 200 : 404).json({ ok });
});

app.delete('/api/transactions/:id', auth, (req, res) => {
  const txId = v.int(req.params.id, 'id', 1, Number.MAX_SAFE_INTEGER);
  const nb = repos.transactions.findNotebookId(txId);
  if (nb === null) return res.status(404).json({ error: 'Lançamento não encontrado.' });
  if (!repos.notebooks.isMember(nb, req.session.userId)) return res.status(403).json({ error: 'Sem permissão para excluir.' });
  const ok = repos.transactions.remove(txId, nb);
  res.status(ok ? 200 : 404).json({ ok });
});

// ---------- Recorrências ----------
app.get('/api/recurring', auth, (req, res) => {
  const a = member(req, req.query.notebookId);
  res.json({ keyVersion: a.keyVersion, rules: repos.recurring.list(a.id) });
});

app.get('/api/recurring/pending', auth, (req, res) => {
  const month = v.yearMonth(req.query.month);
  const a = member(req, req.query.notebookId);
  res.json({ keyVersion: a.keyVersion, rules: repos.recurring.pending(a.id, month) });
});

app.post('/api/recurring', auth, (req, res) => {
  const a = member(req, req.body?.notebookId, req.body?.keyVersion);
  const startDate = v.date(req.body?.startDate);
  const totalMonths = req.body?.totalMonths == null ? null : v.int(req.body.totalMonths, 'totalMonths', 2, 120);
  const day = Math.min(28, Number(startDate.slice(8, 10)));
  res.status(201).json(repos.recurring.add(a.id, req.session.userId, { startDate, day, totalMonths, data: v.data(req.body?.data) }));
});

app.patch('/api/recurring/:id', auth, (req, res) => {
  const ruleId = v.int(req.params.id, 'id', 1, Number.MAX_SAFE_INTEGER);
  const a = member(req, req.body?.notebookId, req.body?.keyVersion);
  const status = v.ruleStatus(req.body?.status);
  const ok = repos.recurring.setStatus(ruleId, a.id, status);
  if (!ok) return res.status(404).json({ error: 'Regra recorrente não encontrada.' });
  res.json({ ok: true, status });
});

app.put('/api/recurring/:id', auth, (req, res) => {
  const ruleId = v.int(req.params.id, 'id', 1, Number.MAX_SAFE_INTEGER);
  const a = member(req, req.body?.notebookId, req.body?.keyVersion);
  const dayOfMonth = req.body?.dayOfMonth == null ? undefined : v.int(req.body.dayOfMonth, 'dayOfMonth', 1, 28);
  const totalMonths = req.body?.totalMonths == null ? null : v.int(req.body.totalMonths, 'totalMonths', 2, 120);
  const ok = repos.recurring.update(ruleId, a.id, { dayOfMonth, totalMonths, data: v.data(req.body?.data) });
  if (!ok) return res.status(404).json({ error: 'Regra recorrente não encontrada.' });
  res.json({ ok: true });
});

app.post('/api/recurring/materialize', auth, (req, res) => {
  const a = member(req, req.body?.notebookId, req.body?.keyVersion);
  const items = v.list(req.body?.items, 'items', 500).map((it) => ({
    ruleId: v.int(it.ruleId, 'ruleId', 1, Number.MAX_SAFE_INTEGER),
    expectedThru: it.expectedThru == null ? null : v.yearMonth(it.expectedThru),
    newThru: v.yearMonth(it.newThru),
    transactions: v.list(it.transactions, 'transactions', 1200).map((t) => ({ date: v.date(t.date), data: v.data(t.data) })),
  }));
  res.json(repos.recurring.applyMaterialization(a.id, req.session.userId, items));
});

// ---------- Orçamentos mensais ----------
app.get('/api/budgets', auth, (req, res) => {
  const month = v.yearMonth(req.query.month);
  const a = member(req, req.query.notebookId);
  res.json({ keyVersion: a.keyVersion, budgets: repos.budgets.listMonth(a.id, month) });
});

app.put('/api/budgets', auth, (req, res) => {
  const a = member(req, req.body?.notebookId, req.body?.keyVersion);
  const month = v.yearMonth(req.body?.month);
  const categoryKey = v.categoryKey(req.body?.categoryKey);
  if (req.body?.data === null || req.body?.data === '') {
    const removed = repos.budgets.remove(a.id, month, categoryKey);
    return res.json({ ok: true, removed });
  }
  const out = repos.budgets.upsert(a.id, req.session.userId, month, categoryKey, v.data(req.body?.data));
  res.json({ ok: true, budget: out });
});

app.use(express.static(path.join(__dirname, 'public')));

app.use((err, req, res, next) => { // eslint-disable-line no-unused-vars
  if (err instanceof AppError) {
    return res.status(err.status).json({ error: err.message, ...(err.code && { code: err.code }) });
  }
  if (err?.type === 'entity.parse.failed' || err instanceof SyntaxError) {
    return res.status(400).json({ error: 'JSON inválido na requisição.' });
  }
  if (err?.type === 'entity.too.large') {
    return res.status(413).json({ error: 'Payload excede o limite permitido.' });
  }
  if (typeof err?.code === 'string' && err.code.startsWith('SQLITE_CONSTRAINT')) {
    return res.status(409).json({ error: 'Conflito de integridade de dados.' });
  }
  if (err?.status >= 400 && err?.status < 500) {
    return res.status(err.status).json({ error: 'Requisição inválida.' });
  }
  console.error(err);
  res.status(500).json({ error: 'Erro interno.' });
});

app.listen(PORT, '127.0.0.1', () => {
  console.log(`Finanças rodando em http://localhost:${PORT}`);
});