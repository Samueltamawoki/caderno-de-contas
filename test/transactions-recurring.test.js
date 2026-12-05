const test = require('node:test');
const assert = require('node:assert/strict');
const { E, memory, payload, signUp, dekOf, addTx } = require('./helpers');
const { planMonths } = require('../public/recurrence');

const setup = async () => { const m = memory(); const ana = await signUp(m.repos, 'ana'); return { ...m, ana, nb: ana.nbId }; };
const decryptAll = async (repos, ana, nb, month) => {
  const dek = await dekOf(repos, ana, nb);
  return Promise.all(repos.transactions.listMonthAndPrevious(nb, month).map(async (r) => ({ date: r.date, ...(await E.decryptJson(r.data, dek)) })));
};

// Faz o que o app.js faz: planeja, cifra no "navegador" e envia para o servidor aplicar.
async function materialize(repos, ana, nb, month) {
  const dek = await dekOf(repos, ana, nb);
  const items = [];
  for (const rule of repos.recurring.pending(nb, month)) {
    const plan = planMonths(rule, month);
    if (!plan.length) continue;
    const base = await E.decryptJson(rule.data, dek);
    const transactions = await Promise.all(plan.map(async (p) => ({
      date: p.date,
      data: await E.encryptJson(rule.totalMonths ? { ...base, description: `${base.description || base.category} (${p.index + 1}/${rule.totalMonths})` } : base, dek),
    })));
    items.push({ ruleId: rule.id, expectedThru: rule.generatedThru, newThru: plan[plan.length - 1].ym, transactions });
  }
  return repos.recurring.applyMaterialization(nb, ana.userId, items);
}
const addRule = async (repos, ana, nb, startDate, totalMonths, p = payload()) => {
  const dek = await dekOf(repos, ana, nb);
  return repos.recurring.add(nb, ana.userId, { startDate, day: Math.min(28, Number(startDate.slice(8, 10))), totalMonths, data: await E.encryptJson(p, dek) });
};

test('transações: payload cifrado no banco, listagem mês + anterior, exclusão restrita ao caderno', async () => {
  const { db, repos, ana, nb } = await setup();
  await addTx(repos, ana, nb, '2026-11-30', payload({ description: 'nov' }));
  const dez = await addTx(repos, ana, nb, '2026-12-01', payload({ description: 'dez' }));
  await addTx(repos, ana, nb, '2026-10-31', payload({ description: 'out' }));
  assert.ok(!JSON.stringify(db.prepare('SELECT * FROM transactions').all()).includes('Mercado'));
  const list = await decryptAll(repos, ana, nb, '2026-12');
  assert.deepEqual(list.map((t) => t.description), ['dez', 'nov']); // date DESC; outubro fora
  assert.equal(repos.transactions.findNotebookId(dez.id), nb);
  assert.equal(repos.transactions.remove(dez.id, nb + 99), false);
  assert.equal(repos.transactions.remove(dez.id, nb), true);
  await assert.rejects(addTx(repos, ana, nb, '2026-02-30'), /CHECK/);
});

test('planMonths: parcelas, dia clampado e idempotência pura', () => {
  const r = { startDate: '2026-01-10', dayOfMonth: 10, totalMonths: 3, generatedThru: null };
  assert.deepEqual(planMonths(r, '2026-12').map((p) => p.ym), ['2026-01', '2026-02', '2026-03']);
  assert.deepEqual(planMonths({ ...r, generatedThru: '2026-03' }, '2026-12'), []);
  assert.deepEqual(planMonths(r, '2025-12'), []);
  assert.equal(planMonths({ ...r, startDate: '2026-01-28', dayOfMonth: 28, totalMonths: null }, '2026-02')[1].date, '2026-02-28');
});

test('recorrência mensal fixa: gera até o mês pedido, sem duplicar, e avança generated_thru', async () => {
  const { db, repos, ana, nb } = await setup();
  await addRule(repos, ana, nb, '2026-10-15', null, payload({ description: 'aluguel' }));
  assert.equal((await materialize(repos, ana, nb, '2026-10')).created, 1);
  assert.equal((await materialize(repos, ana, nb, '2026-12')).created, 2);
  assert.equal((await materialize(repos, ana, nb, '2026-12')).created, 0); // idempotente
  assert.equal(db.prepare('SELECT generated_thru g FROM recurring_rules').get().g, '2026-12');
  assert.deepEqual(db.prepare('SELECT date FROM transactions ORDER BY date').all().map((r) => r.date), ['2026-10-15', '2026-11-15', '2026-12-15']);
  const ivs = db.prepare('SELECT data FROM transactions').all().map((r) => Buffer.from(r.data, 'base64').subarray(0, 12).toString('hex'));
  assert.equal(new Set(ivs).size, ivs.length, 'IV diferente por registro');
});

test('recorrência parcelada: numera (i/n), para no fim e não gera após o total', async () => {
  const { repos, ana, nb } = await setup();
  await addRule(repos, ana, nb, '2026-11-28', 3, payload({ description: 'TV' }));
  await materialize(repos, ana, nb, '2027-06');
  const list = await decryptAll(repos, ana, nb, '2027-01');
  assert.deepEqual(list.map((t) => t.description).sort(), ['TV (2/3)', 'TV (3/3)']);
  assert.equal((await materialize(repos, ana, nb, '2028-01')).created, 0);
});

test('dois membros materializando ao mesmo tempo: o segundo é ignorado (sem parcelas duplicadas)', async () => {
  const { db, repos, ana, nb } = await setup();
  await addRule(repos, ana, nb, '2026-10-10', null);
  const dek = await dekOf(repos, ana, nb);
  const rule = repos.recurring.pending(nb, '2026-12')[0];
  const mk = async () => [{ ruleId: rule.id, expectedThru: null, newThru: '2026-12', transactions: await Promise.all(['2026-10-10', '2026-11-10', '2026-12-10'].map(async (date) => ({ date, data: await E.encryptJson(payload(), dek) }))) }];
  assert.deepEqual(repos.recurring.applyMaterialization(nb, ana.userId, await mk()), { created: 3, skipped: 0 });
  assert.deepEqual(repos.recurring.applyMaterialization(nb, ana.userId, await mk()), { created: 0, skipped: 1 });
  assert.equal(db.prepare('SELECT COUNT(*) c FROM transactions').get().c, 3);
});

test('materialização rejeita datas fora do período da regra (cliente buggy/malicioso) e é atômica', async () => {
  const { db, repos, ana, nb } = await setup();
  await addRule(repos, ana, nb, '2026-10-10', null);
  const rule = repos.recurring.pending(nb, '2026-12')[0];
  const dek = await dekOf(repos, ana, nb);
  const d = async (date) => ({ date, data: await E.encryptJson(payload(), dek) });
  const item = async (dates, newThru) => [{ ruleId: rule.id, expectedThru: null, newThru, transactions: await Promise.all(dates.map(d)) }];
  await assert.rejects(async () => repos.recurring.applyMaterialization(nb, ana.userId, await item(['2026-09-10'], '2026-12')), /fora do período/); // antes do início
  await assert.rejects(async () => repos.recurring.applyMaterialization(nb, ana.userId, await item(['2027-03-10'], '2026-12')), /fora do período/); // além de newThru
  db.exec(`CREATE TRIGGER boom BEFORE INSERT ON transactions WHEN NEW.date = '2026-11-10' BEGIN SELECT RAISE(ABORT,'boom'); END`);
  await assert.rejects(async () => repos.recurring.applyMaterialization(nb, ana.userId, await item(['2026-10-10', '2026-11-10'], '2026-11')), /boom/);
  assert.equal(db.prepare('SELECT COUNT(*) c FROM transactions').get().c, 0, 'nada pela metade');
  assert.equal(db.prepare('SELECT generated_thru g FROM recurring_rules').get().g, null);
});
