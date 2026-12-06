const express = require('express');
const crypto = require('crypto');
const path = require('path');
const { openDatabase } = require('./db');
const { createRepositories, AppError } = require('./repositories');
const v = require('./validators');

const PORT = process.env.PORT || 3000;
const PROD = process.env.NODE_ENV === 'production';
const SESSION_MS = 2 * 60 * 60 * 1000;
const MAX_LOGIN_ATTEMPTS = 8;
const LOGIN_WINDOW_MS = 10 * 60_000;

async function start() {
  const db = await openDatabase(process.env.DB_FILE || undefined);
  const repos = createRepositories(db);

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

  async function startSession(res, actor, extra = {}) {
    const sid = crypto.randomBytes(32).toString('hex');
    await repos.sessions.create(sid, {
      userId: actor.userId,
      username: actor.username,
      legacyUpgrade: Boolean(extra.legacyUpgrade),
      ttlMs: SESSION_MS,
    });
    setSessionCookie(res, sid);
    return sid;
  }

  async function clearSession(sid) {
    await repos.sessions.destroy(sid);
  }

  const asyncHandler = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

  async function auth(req, res, next) {
    const sid = parseCookies(req).sid;
    const s = await repos.sessions.findValid(sid);
    if (!s) {
      await clearSession(sid);
      return res.status(401).json({ error: 'Sessão expirada. Entre novamente.' });
    }
    req.session = s;
    req.sid = sid;
    next();
  }

  setInterval(() => {
    repos.sessions.cleanupExpired().catch((e) => console.error(e));
  }, 60_000).unref();

  async function limitLogin(req, res, next) {
    const st = await repos.sessions.checkRateLimit(req.ip, { maxAttempts: MAX_LOGIN_ATTEMPTS });
    if (st.blocked) {
      return res.status(429).json({ error: 'Muitas tentativas. Aguarde alguns minutos.' });
    }
    req.fail = () => repos.sessions.recordFailedAttempt(st.ip, { windowMs: LOGIN_WINDOW_MS });
    next();
  }

  const denied = () => new AppError(403, 'Acesso negado ao caderno.');
  async function member(req, notebookId, keyVersion) {
    const a = await repos.notebooks.access(notebookId, req.session.userId);
    if (!a) throw denied();
    if (keyVersion !== undefined && Number(keyVersion) !== a.keyVersion) {
      throw new AppError(409, 'A chave do caderno mudou. Recarregue a página.', 'STALE_KEY_VERSION');
    }
    return a;
  }

  // ---------- Autenticação ----------
  app.get('/api/kdf', asyncHandler(async (req, res) => {
    res.json(await repos.users.kdfParams(v.username(String(req.query.username || ''), false)));
  }));

  app.post('/api/register', asyncHandler(limitLogin), asyncHandler(async (req, res) => {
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
    await repos.withTransaction(async (tx) => {
      const user = await repos.users.register(payload, tx);
      await repos.sessions.create(sid, {
        userId: user.userId,
        username: user.username,
        legacyUpgrade: false,
        ttlMs: SESSION_MS,
      });
    });
    setSessionCookie(res, sid);
    res.status(201).json({ username });
  }));

  app.post('/api/login', asyncHandler(limitLogin), asyncHandler(async (req, res) => {
    const username = v.username(req.body?.username, false);
    const authKey = v.blob(req.body?.authKey, 'authKey', { len: 44 });
    try {
      const bundle = await repos.users.login(username, authKey);
      await startSession(res, bundle);
      res.json(bundle);
    } catch (e) {
      if (e instanceof AppError && e.status === 401) await req.fail();
      throw e;
    }
  }));

  app.post('/api/login-legacy', asyncHandler(limitLogin), asyncHandler(async (req, res) => {
    const username = v.username(req.body?.username, false);
    const password = String(req.body?.password || '');
    try {
      const out = await repos.users.legacyLogin(username, password);
      await startSession(res, out, { legacyUpgrade: true });
      res.json(out);
    } catch (e) {
      if (e instanceof AppError && e.status === 401) await req.fail();
      throw e;
    }
  }));

  app.post('/api/upgrade-e2ee', asyncHandler(auth), asyncHandler(async (req, res) => {
    if (!req.session.legacyUpgrade) throw new AppError(403, 'Operação não permitida.');
    const b = req.body || {};
    const payload = {
      salt: v.blob(b.salt, 'salt', { len: 24 }),
      kdfIter: v.int(b.kdfIter, 'kdfIter', 100000, 5000000),
      authKey: v.blob(b.authKey, 'authKey', { len: 44 }),
      wrappedKey: v.blob(b.wrappedKey, 'wrappedKey', { len: 80 }),
    };
    await repos.withTransaction(async (tx) => {
      await repos.users.upgradeToE2ee(req.session.userId, payload, tx);
      await repos.sessions.setLegacyUpgrade(req.session.tokenHash, false);
    });
    req.session.legacyUpgrade = false;
    res.json({ ok: true });
  }));

  app.post('/api/change-password', asyncHandler(auth), asyncHandler(async (req, res) => {
    const payload = v.changePasswordPayload(req.body);
    const nextSid = crypto.randomBytes(32).toString('hex');
    await repos.withTransaction(async (tx) => {
      const actor = await repos.users.changePassword(req.session.userId, payload, tx);
      await repos.sessions.rotateAfterPasswordChange(actor.userId, req.session.tokenHash, {
        sid: nextSid,
        username: actor.username,
        ttlMs: SESSION_MS,
      });
    });
    setSessionCookie(res, nextSid);
    res.json({ ok: true });
  }));

  app.post('/api/logout', asyncHandler(auth), asyncHandler(async (req, res) => {
    await clearSession(req.sid);
    res.clearCookie('sid', { httpOnly: true, sameSite: 'strict', secure: PROD, path: '/' });
    res.json({ ok: true });
  }));

  app.get('/api/me', asyncHandler(auth), (req, res) => res.json({ username: req.session.username }));

  app.get('/api/users/:username/public-key', asyncHandler(auth), asyncHandler(async (req, res) => {
    const k = await repos.notebooks.publicKeyOf(v.username(req.params.username, false));
    if (!k) throw new AppError(404, 'Usuário não encontrado (ou ainda não ativou a conta).');
    res.json(k);
  }));

  // ---------- Cadernos e compartilhamento ----------
  app.get('/api/notebooks', asyncHandler(auth), asyncHandler(async (req, res) => {
    res.json(await repos.notebooks.list(req.session.userId));
  }));

  app.post('/api/notebooks', asyncHandler(auth), asyncHandler(async (req, res) => {
    res.status(201).json(await repos.notebooks.create(req.session.userId, v.notebookBlobs(req.body)));
  }));

  app.get('/api/notebooks/:id/members', asyncHandler(auth), asyncHandler(async (req, res) => {
    const a = await repos.notebooks.access(req.params.id, req.session.userId);
    if (!a) return res.status(404).json({ error: 'Caderno não encontrado.' });
    const listMembers = await repos.notebooks.members(a.id);
    res.json({
      notebookId: a.id,
      isOwner: a.isOwner,
      keyVersion: a.keyVersion,
      members: listMembers.map(({ publicKey, ...m }) => m),
    });
  }));

  app.post('/api/notebooks/:id/share', asyncHandler(auth), asyncHandler(async (req, res) => {
    const a = await member(req, req.params.id, req.body?.keyVersion);
    const target = v.username(req.body?.username, false);
    if (target === req.session.username) throw new AppError(400, 'Informe o usuário com quem deseja compartilhar.');
    res.status(201).json(await repos.notebooks.share(a, target, v.blob(req.body?.wrappedDek, 'wrappedDek', { len: 124 })));
  }));

  app.get('/api/notebooks/:id/data', asyncHandler(auth), asyncHandler(async (req, res) => {
    const a = await member(req, req.params.id);
    if (!a.isOwner) throw new AppError(403, 'Apenas o dono pode fazer isso.');
    res.json(await repos.notebooks.dump(a));
  }));

  app.post('/api/notebooks/:id/remove-member', asyncHandler(auth), asyncHandler(async (req, res) => {
    const a = await member(req, req.params.id);
    const b = req.body || {};
    res.json(await repos.notebooks.rotate(a, {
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
  }));

  // ---------- Transações ----------
  app.get('/api/transactions', asyncHandler(auth), asyncHandler(async (req, res) => {
    const month = v.yearMonth(req.query.month);
    const a = await member(req, req.query.notebookId);
    res.json({ keyVersion: a.keyVersion, transactions: await repos.transactions.listMonthAndPrevious(a.id, month) });
  }));

  app.post('/api/transactions', asyncHandler(auth), asyncHandler(async (req, res) => {
    const a = await member(req, req.body?.notebookId, req.body?.keyVersion);
    const out = await repos.transactions.add(a.id, req.session.userId, v.date(req.body?.date), v.data(req.body?.data));
    res.status(201).json(out);
  }));

  app.put('/api/transactions/:id', asyncHandler(auth), asyncHandler(async (req, res) => {
    const txId = v.int(req.params.id, 'id', 1, Number.MAX_SAFE_INTEGER);
    const nbId = await repos.transactions.findNotebookId(txId);
    if (nbId === null) return res.status(404).json({ error: 'Lançamento não encontrado.' });
    const a = await member(req, nbId, req.body?.keyVersion);
    const ok = await repos.transactions.update(txId, a.id, v.date(req.body?.date), v.data(req.body?.data));
    res.status(ok ? 200 : 404).json({ ok });
  }));

  app.delete('/api/transactions/:id', asyncHandler(auth), asyncHandler(async (req, res) => {
    const txId = v.int(req.params.id, 'id', 1, Number.MAX_SAFE_INTEGER);
    const nb = await repos.transactions.findNotebookId(txId);
    if (nb === null) return res.status(404).json({ error: 'Lançamento não encontrado.' });
    if (!(await repos.notebooks.isMember(nb, req.session.userId))) {
      return res.status(403).json({ error: 'Sem permissão para excluir.' });
    }
    const ok = await repos.transactions.remove(txId, nb);
    res.status(ok ? 200 : 404).json({ ok });
  }));

  // ---------- Recorrências ----------
  app.get('/api/recurring', asyncHandler(auth), asyncHandler(async (req, res) => {
    const a = await member(req, req.query.notebookId);
    res.json({ keyVersion: a.keyVersion, rules: await repos.recurring.list(a.id) });
  }));

  app.get('/api/recurring/pending', asyncHandler(auth), asyncHandler(async (req, res) => {
    const month = v.yearMonth(req.query.month);
    const a = await member(req, req.query.notebookId);
    res.json({ keyVersion: a.keyVersion, rules: await repos.recurring.pending(a.id, month) });
  }));

  app.post('/api/recurring', asyncHandler(auth), asyncHandler(async (req, res) => {
    const a = await member(req, req.body?.notebookId, req.body?.keyVersion);
    const startDate = v.date(req.body?.startDate);
    const totalMonths = req.body?.totalMonths == null ? null : v.int(req.body.totalMonths, 'totalMonths', 2, 120);
    const day = Math.min(28, Number(startDate.slice(8, 10)));
    res.status(201).json(await repos.recurring.add(a.id, req.session.userId, { startDate, day, totalMonths, data: v.data(req.body?.data) }));
  }));

  app.patch('/api/recurring/:id', asyncHandler(auth), asyncHandler(async (req, res) => {
    const ruleId = v.int(req.params.id, 'id', 1, Number.MAX_SAFE_INTEGER);
    const a = await member(req, req.body?.notebookId, req.body?.keyVersion);
    const status = v.ruleStatus(req.body?.status);
    const ok = await repos.recurring.setStatus(ruleId, a.id, status);
    if (!ok) return res.status(404).json({ error: 'Regra recorrente não encontrada.' });
    res.json({ ok: true, status });
  }));

  app.put('/api/recurring/:id', asyncHandler(auth), asyncHandler(async (req, res) => {
    const ruleId = v.int(req.params.id, 'id', 1, Number.MAX_SAFE_INTEGER);
    const a = await member(req, req.body?.notebookId, req.body?.keyVersion);
    const dayOfMonth = req.body?.dayOfMonth == null ? undefined : v.int(req.body.dayOfMonth, 'dayOfMonth', 1, 28);
    const totalMonths = req.body?.totalMonths == null ? null : v.int(req.body.totalMonths, 'totalMonths', 2, 120);
    const ok = await repos.recurring.update(ruleId, a.id, { dayOfMonth, totalMonths, data: v.data(req.body?.data) });
    if (!ok) return res.status(404).json({ error: 'Regra recorrente não encontrada.' });
    res.json({ ok: true });
  }));

  app.post('/api/recurring/materialize', asyncHandler(auth), asyncHandler(async (req, res) => {
    const a = await member(req, req.body?.notebookId, req.body?.keyVersion);
    const items = v.list(req.body?.items, 'items', 500).map((it) => ({
      ruleId: v.int(it.ruleId, 'ruleId', 1, Number.MAX_SAFE_INTEGER),
      expectedThru: it.expectedThru == null ? null : v.yearMonth(it.expectedThru),
      newThru: v.yearMonth(it.newThru),
      transactions: v.list(it.transactions, 'transactions', 1200).map((t) => ({ date: v.date(t.date), data: v.data(t.data) })),
    }));
    res.json(await repos.recurring.applyMaterialization(a.id, req.session.userId, items));
  }));

  // ---------- Orçamentos mensais ----------
  app.get('/api/budgets', asyncHandler(auth), asyncHandler(async (req, res) => {
    const month = v.yearMonth(req.query.month);
    const a = await member(req, req.query.notebookId);
    res.json({ keyVersion: a.keyVersion, budgets: await repos.budgets.listMonth(a.id, month) });
  }));

  app.put('/api/budgets', asyncHandler(auth), asyncHandler(async (req, res) => {
    const a = await member(req, req.body?.notebookId, req.body?.keyVersion);
    const month = v.yearMonth(req.body?.month);
    const categoryKey = v.categoryKey(req.body?.categoryKey);
    if (req.body?.data === null || req.body?.data === '') {
      const removed = await repos.budgets.remove(a.id, month, categoryKey);
      return res.json({ ok: true, removed });
    }
    const out = await repos.budgets.upsert(a.id, req.session.userId, month, categoryKey, v.data(req.body?.data));
    res.json({ ok: true, budget: out });
  }));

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
}

start().catch((err) => {
  console.error('Falha ao iniciar servidor:', err);
  process.exit(1);
});