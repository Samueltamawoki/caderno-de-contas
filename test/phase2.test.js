const test = require('node:test');
const assert = require('node:assert/strict');
const { E, memory, payload, signUp, dekOf, addTx } = require('./helpers');
const { planMonths } = require('../public/recurrence');

test('Fase 2: edição de lançamento e orçamentos mensais cifrados no banco', async () => {
  const { db, repos } = memory();
  const ana = await signUp(repos, 'ana');
  const dek = await dekOf(repos, ana, ana.nbId);

  const tx = await addTx(repos, ana, ana.nbId, '2026-12-03', payload({ description: 'original', amount: 25, account: 'Pix' }));
  const updated = repos.transactions.update(tx.id, ana.nbId, '2026-12-04', await E.encryptJson(payload({ description: 'editado', amount: 40, account: 'Carteira' }), dek));
  assert.equal(updated, true);

  const rows = repos.transactions.listMonthAndPrevious(ana.nbId, '2026-12');
  const dec = await E.decryptJson(rows[0].data, dek);
  assert.equal(rows[0].date, '2026-12-04');
  assert.equal(dec.description, 'editado');
  assert.equal(dec.amount, 40);

  const budgetEnc = await E.encryptJson({ category: 'Mercado', limit: 800 }, dek);
  repos.budgets.upsert(ana.nbId, ana.userId, '2026-12', 'mercado', budgetEnc);
  const bList = repos.budgets.listMonth(ana.nbId, '2026-12');
  assert.equal(bList.length, 1);
  assert.equal((await E.decryptJson(bList[0].data, dek)).limit, 800);
  assert.ok(!JSON.stringify(db.prepare('SELECT * FROM category_budgets').all()).includes('800'));
});

test('Fase 2: pausar, retomar e cancelar regras recorrentes', async () => {
  const { repos } = memory();
  const ana = await signUp(repos, 'ana');
  const dek = await dekOf(repos, ana, ana.nbId);
  const rule = repos.recurring.add(ana.nbId, ana.userId, {
    startDate: '2026-12-10',
    day: 10,
    totalMonths: 3,
    data: await E.encryptJson(payload({ description: 'Academia' }), dek),
  });

  assert.equal(repos.recurring.setStatus(rule.id, ana.nbId, 'paused'), true);
  assert.equal(repos.recurring.pending(ana.nbId, '2026-12').length, 0);
  assert.deepEqual(planMonths({ ...rule, status: 'paused' }, '2026-12'), []);

  assert.equal(repos.recurring.setStatus(rule.id, ana.nbId, 'active'), true);
  assert.equal(repos.recurring.pending(ana.nbId, '2026-12').length, 1);

  assert.equal(repos.recurring.setStatus(rule.id, ana.nbId, 'cancelled'), true);
  assert.equal(repos.recurring.pending(ana.nbId, '2026-12').length, 0);
  assert.equal(repos.recurring.list(ana.nbId)[0].status, 'cancelled');
});