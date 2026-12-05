(() => {
  const $ = (id) => document.getElementById(id);
  const brl = new Intl.NumberFormat('pt-BR', { style: 'currency', currency: 'BRL' });
  const INCOME_CATS = new Set(['salário', 'salario', 'investimentos', 'renda', 'receita']);
  const PAGE_HASH = {
    expense: '#despesa',
    income: '#receita',
    transfer: '#transferencia',
  };
  const HASH_PAGE = {
    '#despesa': 'expense',
    '#receita': 'income',
    '#transferencia': 'transfer',
  };
  let mode = 'login';
  let activePage = HASH_PAGE[location.hash] || 'expense';
  let month = localYearMonth(new Date());
  let notebooks = [];
  let currentNotebookId = null;
  let editingTxId = null;
  let allDecryptedTxs = [];
  let budgetsMap = new Map();

  let keys = null;
  const deks = new Map();

  function isRealDateStr(s) {
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(s || ''));
    if (!m) return false;
    const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
    const dt = new Date(Date.UTC(y, mo - 1, d));
    return dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 && dt.getUTCDate() === d;
  }

  function localDateStr(d = new Date()) {
    const y = d.getFullYear();
    const m = String(d.getMonth() + 1).padStart(2, '0');
    const day = String(d.getDate()).padStart(2, '0');
    return `${y}-${m}-${day}`;
  }

  function localYearMonth(d = new Date()) {
    return localDateStr(d).slice(0, 7);
  }

  async function api(path, method = 'GET', body) {
    const res = await fetch('/api' + path, {
      method,
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'fetch' },
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      if (res.status === 401 && !path.startsWith('/login') && path !== '/register') showAuth();
      const err = new Error(data.error || 'Algo deu errado.');
      err.code = data.code;
      err.status = res.status;
      throw err;
    }
    return data;
  }

  async function dekOf(nb) {
    const k = `${nb.id}:${nb.keyVersion}`;
    if (!deks.has(k)) {
      if (nb.wrapScheme !== 'sealed-x25519-v1') throw new Error('Este caderno ainda não foi atualizado para a nova criptografia. Peça ao dono para entrar novamente.');
      deks.set(k, await E2EE.openSealed(nb.wrappedDek, keys.privateKey, keys.publicKey));
    }
    return deks.get(k);
  }
  const currentNb = () => notebooks.find((n) => n.id === currentNotebookId) || null;

  function syncTransferField(typeVal) {
    const isTransfer = typeVal === 'transfer';
    const toRow = document.querySelector('.to-row');
    const accLabel = $('account-label');
    if (toRow) toRow.hidden = !isTransfer;
    if (accLabel && accLabel.firstChild) {
      accLabel.firstChild.textContent = isTransfer ? 'Conta origem ' : 'Meio / Conta ';
    }
  }

  function setPage(nextPage, { syncFilter = true, updateHash = true } = {}) {
    activePage = PAGE_HASH[nextPage] ? nextPage : 'expense';
    if (updateHash && location.hash !== PAGE_HASH[activePage]) {
      history.replaceState(null, '', PAGE_HASH[activePage]);
    }
    document.querySelectorAll('.page-tab').forEach((btn) => {
      const isOn = btn.dataset.page === activePage;
      btn.classList.toggle('on', isOn);
      btn.setAttribute('aria-current', isOn ? 'page' : 'false');
    });

    syncTransferField(activePage);

    const titleEl = $('tx-form-title');
    if (titleEl && !editingTxId) {
      titleEl.textContent =
        activePage === 'income' ? 'Nova receita'
        : activePage === 'transfer' ? 'Nova transferência'
        : 'Nova despesa';
    }

    if (syncFilter && $('filter-type')) {
      $('filter-type').value = activePage;
    }
    if (allDecryptedTxs.length) render(allDecryptedTxs);
  }

  document.querySelectorAll('.page-tab').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.preventDefault();
      setPage(btn.dataset.page, { syncFilter: true, updateHash: true });
    });
  });

  window.addEventListener('hashchange', () => {
    const pageFromHash = HASH_PAGE[location.hash];
    if (pageFromHash && pageFromHash !== activePage) {
      setPage(pageFromHash, { syncFilter: true, updateHash: false });
    }
  });

  async function establishSession(username, password) {
    const p = await api('/kdf?username=' + encodeURIComponent(username));
    if (p.kdf === 'scrypt-legacy') {
      const r = await api('/login-legacy', 'POST', { username, password });
      const mk = E2EE.fromB64(r.masterKey);
      await api('/upgrade-e2ee', 'POST', await E2EE.rewrapForPassword(password, mk));
      return E2EE.unlockWithMasterKey(mk, r);
    }
    const { kek, authKey } = await E2EE.deriveFromPassword(password, p.salt, p.iterations);
    const r = await api('/login', 'POST', { username, authKey });
    return E2EE.unlockAccount(kek, r);
  }

  async function createAccount(username, password) {
    if (password.length < 10) throw new Error('A senha precisa ter pelo menos 10 caracteres.');
    const { payload, session } = await E2EE.createAccount(password);
    const notebook = await E2EE.createNotebook(`Caderno de ${username}`, session.publicKey);
    await api('/register', 'POST', { username, ...payload, notebook: { nameEnc: notebook.nameEnc, wrappedDek: notebook.wrappedDek } });
    return session;
  }

  function showAuth() {
    keys = null;
    deks.clear();
    notebooks = [];
    currentNotebookId = null;
    editingTxId = null;
    allDecryptedTxs = [];
    budgetsMap.clear();
    $('app').hidden = true;
    $('share-panel').hidden = true;
    if ($('password-panel')) $('password-panel').hidden = true;
    $('auth').hidden = false;
  }

  async function showApp(username) {
    $('auth').hidden = true;
    $('app').hidden = false;
    $('who').textContent = username;
    $('tx-form').elements.date.value = localDateStr();
    setPage(activePage, { syncFilter: true, updateHash: false });
    await loadNotebooks();
    await load();
  }

  function setMode(m) {
    mode = m;
    $('tab-login').classList.toggle('on', m === 'login');
    $('tab-register').classList.toggle('on', m === 'register');
    $('tab-login').setAttribute('aria-selected', String(m === 'login'));
    $('tab-register').setAttribute('aria-selected', String(m === 'register'));
    $('a-submit').textContent = m === 'login' ? 'Entrar' : 'Criar conta';
    $('a-hint').hidden = m === 'login';
    $('a-pass').autocomplete = m === 'login' ? 'current-password' : 'new-password';
    $('a-err').textContent = '';
  }

  $('tab-login').onclick = () => setMode('login');
  $('tab-register').onclick = () => setMode('register');

  $('auth-form').onsubmit = async (e) => {
    e.preventDefault();
    $('a-err').textContent = '';
    const btn = $('a-submit');
    btn.disabled = true;
    try {
      const username = $('a-user').value.trim().toLowerCase();
      const password = $('a-pass').value;
      keys = mode === 'login' ? await establishSession(username, password) : await createAccount(username, password);
      $('a-pass').value = '';
      await showApp(username);
    } catch (err) {
      keys = null;
      $('a-err').textContent = err.name === 'OperationError' ? 'Usuário ou senha incorretos.' : err.message;
    } finally {
      btn.disabled = false;
    }
  };

  if ($('toggle-password')) {
    $('toggle-password').onclick = () => {
      $('share-panel').hidden = true;
      $('password-panel').hidden = !$('password-panel').hidden;
      $('pw-err').textContent = '';
    };
  }

  if ($('password-form')) {
    $('password-form').onsubmit = async (e) => {
      e.preventDefault();
      $('pw-err').textContent = '';
      if (!keys || !keys.masterKey) { showAuth(); return; }
      const currentPassword = $('pw-current').value;
      const newPassword = $('pw-next').value;
      const confirmPassword = $('pw-confirm').value;
      if (newPassword.length < 10) { $('pw-err').textContent = 'A nova senha precisa ter pelo menos 10 caracteres.'; return; }
      if (newPassword !== confirmPassword) { $('pw-err').textContent = 'A confirmação da nova senha não confere.'; return; }
      const btn = e.target.querySelector('button[type="submit"]');
      btn.disabled = true;
      try {
        const username = $('who').textContent.trim().toLowerCase();
        const kdf = await api('/kdf?username=' + encodeURIComponent(username));
        const { authKey: currentAuthKey } = await E2EE.deriveFromPassword(currentPassword, kdf.salt, kdf.iterations);
        const rewrapped = await E2EE.rewrapForPassword(newPassword, keys.masterKey, E2EE.DEFAULT_ITERATIONS);
        await api('/change-password', 'POST', { currentAuthKey, ...rewrapped });
        $('pw-current').value = '';
        $('pw-next').value = '';
        $('pw-confirm').value = '';
        $('password-panel').hidden = true;
        $('tx-err').textContent = 'Senha atualizada com sucesso.';
      } catch (err) {
        $('pw-err').textContent = err.message;
      } finally {
        btn.disabled = false;
      }
    };
  }

  $('logout').onclick = async () => {
    await api('/logout', 'POST').catch(() => {});
    showAuth();
  };

  async function loadNotebooks(selectId) {
    const raw = await api('/notebooks');
    notebooks = await Promise.all(raw.map(async (n) => {
      let name = n.nameLegacy || '(caderno bloqueado)';
      try {
        if (n.nameEnc) name = await E2EE.decryptText(n.nameEnc, await dekOf(n));
      } catch { name = '(não foi possível abrir este caderno)'; }
      return { ...n, name };
    }));
    if (selectId) currentNotebookId = Number(selectId);
    else if (!notebooks.some((n) => n.id === currentNotebookId)) {
      currentNotebookId = notebooks[0] ? notebooks[0].id : null;
    }

    const sel = $('notebook-select');
    sel.replaceChildren();
    for (const nb of notebooks) {
      const opt = document.createElement('option');
      opt.value = nb.id;
      opt.textContent = nb.memberCount > 1 ? `${nb.name} (${nb.memberCount})` : nb.name;
      opt.selected = nb.id === currentNotebookId;
      sel.append(opt);
    }
  }

  $('notebook-select').onchange = async (e) => {
    currentNotebookId = Number(e.target.value);
    cancelEdit();
    if (!$('share-panel').hidden) await loadMembers();
    await load();
  };

  $('new-notebook').onclick = async () => {
    const name = window.prompt('Nome do novo caderno de contas:');
    if (!name || !name.trim()) return;
    try {
      const nbk = await E2EE.createNotebook(name.trim().slice(0, 60), keys.publicKey);
      const created = await api('/notebooks', 'POST', { nameEnc: nbk.nameEnc, wrappedDek: nbk.wrappedDek });
      await loadNotebooks(created.id);
      await load();
      if (!$('share-panel').hidden) await loadMembers();
    } catch (err) {
      $('tx-err').textContent = err.message;
    }
  };

  async function loadMembers() {
    if (!currentNotebookId) return;
    $('share-err').textContent = '';
    try {
      const data = await api(`/notebooks/${currentNotebookId}/members`);
      const ul = $('member-list');
      ul.replaceChildren();
      for (const m of data.members) {
        const li = document.createElement('li');
        const span = document.createElement('span');
        span.textContent = `${m.username} (${m.role === 'owner' ? 'dono' : 'membro'})`;
        li.append(span);
        if (data.isOwner && m.role !== 'owner') {
          const rm = document.createElement('button');
          rm.type = 'button';
          rm.className = 'ghost';
          rm.textContent = 'Remover';
          rm.onclick = async () => {
            try {
              rm.disabled = true;
              await removeMemberAndRotate(m.id);
              await loadMembers();
              await loadNotebooks(currentNotebookId);
            } catch (err) {
              rm.disabled = false;
              $('share-err').textContent = err.message;
            }
          };
          li.append(rm);
        }
        ul.append(li);
      }
    } catch (err) {
      $('share-err').textContent = err.message;
    }
  }

  $('toggle-share').onclick = async () => {
    if ($('password-panel')) $('password-panel').hidden = true;
    $('share-panel').hidden = !$('share-panel').hidden;
    if (!$('share-panel').hidden) await loadMembers();
  };

  $('share-form').onsubmit = async (e) => {
    e.preventDefault();
    $('share-err').textContent = '';
    const username = $('share-user').value.trim();
    try {
      const nb = currentNb();
      const target = await api(`/users/${encodeURIComponent(username.toLowerCase())}/public-key`);
      const wrappedDek = await E2EE.sealTo(target.publicKey, await dekOf(nb));
      await api(`/notebooks/${nb.id}/share`, 'POST', { username, keyVersion: nb.keyVersion, wrappedDek });
      $('share-user').value = '';
      await loadMembers();
      await loadNotebooks(currentNotebookId);
    } catch (err) {
      $('share-err').textContent = err.message;
    }
  };

  function shiftMonth(delta) {
    const [y, m] = month.split('-').map(Number);
    const d = new Date(y, m - 1 + delta, 1);
    month = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
    load();
  }
  $('prev').onclick = () => shiftMonth(-1);
  $('next').onclick = () => shiftMonth(1);

  function previousMonthStr(ym) {
    const [y, m] = ym.split('-').map(Number);
    const d = new Date(y, m - 2, 1);
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
  }

  async function removeMemberAndRotate(userId) {
    const nb = currentNb();
    const oldDek = await dekOf(nb);
    const dump = await api(`/notebooks/${nb.id}/data`);
    const stay = dump.members.filter((m) => m.id !== userId);
    const pending = stay.filter((m) => !m.publicKey).map((m) => m.username);
    if (pending.length) throw new Error(`Peça para ${pending.join(', ')} entrar uma vez antes de remover membros.`);
    const newDek = E2EE.newDek();
    const redo = async (blob) => E2EE.aesEncrypt(await E2EE.aesDecrypt(blob, oldDek), newDek);
    await api(`/notebooks/${nb.id}/remove-member`, 'POST', {
      userId,
      keyVersion: dump.keyVersion,
      nameEnc: await E2EE.encryptText(nb.name, newDek),
      wraps: await Promise.all(stay.map(async (m) => ({ userId: m.id, wrappedDek: await E2EE.sealTo(m.publicKey, newDek) }))),
      transactions: await Promise.all(dump.transactions.map(async (t) => ({ id: t.id, data: await redo(t.data) }))),
      rules: await Promise.all(dump.rules.map(async (r) => ({ id: r.id, data: await redo(r.data) }))),
    });
    deks.clear();
  }

  async function materialize(nb, dek) {
    const r = await api(`/recurring/pending?notebookId=${nb.id}&month=${month}`);
    const items = [];
    for (const rule of r.rules) {
      const plan = Recurrence.planMonths(rule, month);
      if (!plan.length) continue;
      const payload = await E2EE.decryptJson(rule.data, dek);
      const transactions = await Promise.all(plan.map(async (p) => {
        const item = rule.totalMonths
          ? { ...payload, description: `${payload.description || payload.category} (${p.index + 1}/${rule.totalMonths})` }
          : payload;
        return { date: p.date, data: await E2EE.encryptJson(item, dek) };
      }));
      items.push({ ruleId: rule.id, expectedThru: rule.generatedThru, newThru: plan[plan.length - 1].ym, transactions });
    }
    if (items.length) await api('/recurring/materialize', 'POST', { notebookId: nb.id, keyVersion: nb.keyVersion, items });
  }

  async function loadRulesAndBudgets(nb, dek) {
    const rulesList = $('rules-list');
    if (rulesList) {
      rulesList.replaceChildren();
      const rr = await api(`/recurring?notebookId=${nb.id}`);
      for (const rule of rr.rules) {
        let info = {};
        try { info = await E2EE.decryptJson(rule.data, dek); } catch {}
        const li = document.createElement('li');
        const span = document.createElement('span');
        const kind = rule.totalMonths ? `${rule.totalMonths}x` : 'mensal';
        const stLabel = rule.status === 'paused' ? 'pausada' : rule.status === 'cancelled' ? 'cancelada' : 'ativa';
        span.textContent = `${info.description || info.category || 'Regra'} (${kind}, dia ${rule.dayOfMonth}, ${stLabel})`;
        li.append(span);

        if (rule.status !== 'cancelled') {
          const toggleBtn = document.createElement('button');
          toggleBtn.type = 'button';
          toggleBtn.className = 'ghost';
          toggleBtn.textContent = rule.status === 'paused' ? 'Retomar' : 'Pausar';
          toggleBtn.onclick = async () => {
            await api(`/recurring/${rule.id}`, 'PATCH', {
              notebookId: nb.id,
              keyVersion: nb.keyVersion,
              status: rule.status === 'paused' ? 'active' : 'paused',
            });
            await load();
          };
          const cancelBtn = document.createElement('button');
          cancelBtn.type = 'button';
          cancelBtn.className = 'ghost';
          cancelBtn.textContent = 'Cancelar série';
          cancelBtn.onclick = async () => {
            await api(`/recurring/${rule.id}`, 'PATCH', {
              notebookId: nb.id,
              keyVersion: nb.keyVersion,
              status: 'cancelled',
            });
            await load();
          };
          li.append(toggleBtn, cancelBtn);
        }
        rulesList.append(li);
      }
    }

    budgetsMap.clear();
    const br = await api(`/budgets?notebookId=${nb.id}&month=${month}`);
    for (const b of br.budgets) {
      try {
        const dec = await E2EE.decryptJson(b.data, dek);
        if (Number(dec.limit) > 0) {
          budgetsMap.set(b.categoryKey, { limit: Number(dec.limit), category: dec.category || b.categoryKey });
        }
      } catch {}
    }
  }

  async function load(retried = false) {
    const [y, m] = month.split('-').map(Number);
    $('month-label').textContent = new Date(y, m - 1, 1).toLocaleDateString('pt-BR', { month: 'long', year: 'numeric' });
    $('tx-err').textContent = '';
    const nb = currentNb();
    if (!nb) {
      allDecryptedTxs = [];
      return render([]);
    }
    try {
      const dek = await dekOf(nb);
      await materialize(nb, dek);
      await loadRulesAndBudgets(nb, dek);
      const q = new URLSearchParams({ month, notebookId: String(nb.id) });
      const r = await api('/transactions?' + q.toString());
      if (r.keyVersion !== nb.keyVersion) throw Object.assign(new Error('A chave do caderno mudou.'), { code: 'STALE_KEY_VERSION' });
      let unreadable = 0;
      const txs = [];
      for (const row of r.transactions) {
        try { txs.push({ id: row.id, notebookId: nb.id, date: row.date, ...(await E2EE.decryptJson(row.data, dek)) }); } catch { unreadable++; }
      }
      allDecryptedTxs = txs;
      render(txs);
      if (unreadable) $('tx-err').textContent = `${unreadable} lançamento(s) não puderam ser decifrados (dados adulterados ou chave antiga).`;
    } catch (err) {
      if (err.code === 'STALE_KEY_VERSION' && !retried) { await loadNotebooks(nb.id); return load(true); }
      $('tx-err').textContent = err.message;
    }
  }

  function startEdit(tx) {
    editingTxId = tx.id;
    const f = $('tx-form').elements;
    const typeVal = tx.type === 'income' ? 'income' : tx.type === 'transfer' ? 'transfer' : 'expense';
    setPage(typeVal, { syncFilter: false, updateHash: false });
    f.amount.value = String(Number(tx.amount) || '');
    f.date.value = tx.date;
    f.category.value = tx.category || '';
    if (f.account) f.account.value = tx.account || '';
    if (f.toAccount) f.toAccount.value = tx.toAccount || '';
    f.description.value = tx.description || '';
    if (f.installments) { f.installments.value = ''; f.installments.disabled = true; }
    if (f.recurring) { f.recurring.checked = false; f.recurring.disabled = true; }
    if ($('tx-form-title')) $('tx-form-title').textContent = 'Editar lançamento';
    if ($('tx-submit')) $('tx-submit').textContent = 'Salvar alterações';
    if ($('tx-cancel-edit')) $('tx-cancel-edit').hidden = false;
  }

  function cancelEdit() {
    editingTxId = null;
    const f = $('tx-form').elements;
    if (f.installments) f.installments.disabled = false;
    if (f.recurring) f.recurring.disabled = false;
    if ($('tx-form-title')) {
      $('tx-form-title').textContent =
        activePage === 'income' ? 'Nova receita'
        : activePage === 'transfer' ? 'Nova transferência'
        : 'Nova despesa';
    }
    if ($('tx-submit')) $('tx-submit').textContent = 'Adicionar';
    if ($('tx-cancel-edit')) $('tx-cancel-edit').hidden = true;
    f.amount.value = '';
    f.category.value = '';
    if (f.account) f.account.value = '';
    if (f.toAccount) f.toAccount.value = '';
    f.description.value = '';
    if (f.installments) f.installments.value = '';
    if (f.recurring) f.recurring.checked = false;
  }

  if ($('tx-cancel-edit')) $('tx-cancel-edit').onclick = cancelEdit;

  function classifyCategoryKind(categoryName, txTypesSeen) {
    const key = String(categoryName || '').trim().toLowerCase();
    if (INCOME_CATS.has(key)) return 'income';
    if (key === 'transferência' || key === 'transferencia') return 'transfer';
    if (key === 'outros' || key === 'outro') return 'other';
    if (txTypesSeen.has(key)) return txTypesSeen.get(key);
    return 'expense';
  }

  function render(txs) {
    const list = $('list');
    list.replaceChildren();

    const prevMonth = previousMonthStr(month);
    let prevBal = 0;
    let inc = 0;
    let out = 0;
    const byCat = {};
    const byCatLower = {};
    const incByCatLower = {};
    const catKindSeen = new Map();
    const currentMonthTxs = [];

    for (const t of txs) {
      const txMonth = String(t.date || '').slice(0, 7);
      const amt = Number(t.amount) || 0;

      if (txMonth === prevMonth) {
        if (t.type === 'income') prevBal += amt;
        else if (t.type === 'expense') prevBal -= amt;
      } else if (txMonth === month) {
        currentMonthTxs.push(t);
        const cat = t.category || 'Outros';
        const catKey = cat.trim().toLowerCase();
        if (t.type === 'income') {
          inc += amt;
          incByCatLower[catKey] = (incByCatLower[catKey] || 0) + amt;
          if (!catKindSeen.has(catKey)) catKindSeen.set(catKey, 'income');
        } else if (t.type === 'expense') {
          out += amt;
          byCat[cat] = (byCat[cat] || 0) + amt;
          byCatLower[catKey] = (byCatLower[catKey] || 0) + amt;
          if (!catKindSeen.has(catKey)) catKindSeen.set(catKey, 'expense');
        }
      }
    }

    const qText = ($('filter-q') ? $('filter-q').value : '').trim().toLowerCase();
    const qType = $('filter-type') ? $('filter-type').value : 'all';
    const filteredTxs = currentMonthTxs.filter((t) => {
      if (qType !== 'all' && (t.type || 'expense') !== qType) return false;
      if (!qText) return true;
      const hay = `${t.description || ''} ${t.category || ''} ${t.account || ''} ${t.toAccount || ''}`.toLowerCase();
      return hay.includes(qText);
    });

    $('empty').hidden = filteredTxs.length > 0;
    list.hidden = filteredTxs.length === 0;

    filteredTxs.forEach((t, idx) => {
      const li = document.createElement('li');
      li.style.animationDelay = `${Math.min(idx * 35, 280)}ms`;

      const d = document.createElement('span'); d.className = 'd';
      d.textContent = t.date.slice(8, 10) + '/' + t.date.slice(5, 7) + '/' + t.date.slice(2, 4);
      const title = document.createElement('span'); title.className = 't';
      title.textContent = t.description || t.category || 'Transferência';
      const metaParts = [t.category, t.account ? (t.toAccount ? `${t.account} → ${t.toAccount}` : t.account) : ''].filter(Boolean);
      if (metaParts.length) {
        const s = document.createElement('small');
        s.textContent = metaParts.join(' · ');
        title.append(s);
      }
      const v = document.createElement('span');
      const isInc = t.type === 'income';
      const isTrf = t.type === 'transfer';
      v.className = 'v ' + (isInc ? 'in' : isTrf ? 'ghost' : 'out');
      v.textContent = (isInc ? '+ ' : isTrf ? '⇄ ' : '− ') + brl.format(Number(t.amount) || 0);

      const editBtn = document.createElement('button');
      editBtn.type = 'button';
      editBtn.className = 'ghost';
      editBtn.textContent = 'Editar';
      editBtn.onclick = () => startEdit(t);

      const del = document.createElement('button'); del.className = 'del'; del.textContent = 'Excluir';
      del.setAttribute('aria-label', 'Excluir ' + (t.description || t.category || 'lançamento'));
      del.onclick = async () => {
        try {
          await api('/transactions/' + t.id, 'DELETE');
          if (editingTxId === t.id) cancelEdit();
          await load();
        } catch (err) {
          $('tx-err').textContent = err.message;
        }
      };
      li.append(d, title, v, editBtn, del);
      list.append(li);
    });

    const bal = prevBal + inc - out;
    $('balance').textContent = brl.format(bal);
    $('balance').className = 'balance ' + (bal < 0 ? 'out' : 'in');
    $('t-in').textContent = brl.format(inc);
    $('t-out').textContent = brl.format(out);

    const prevEl = $('prev-balance');
    if (prevEl) {
      prevEl.textContent = (prevBal >= 0 ? '+ ' : '− ') + brl.format(Math.abs(prevBal));
      prevEl.className = prevBal < 0 ? 'out' : 'in';
    }

    const cats = $('cats');
    cats.replaceChildren();
    const sorted = Object.entries(byCat).sort((a, b) => b[1] - a[1]);
    if (!sorted.length) { const li = document.createElement('li'); li.textContent = 'Sem despesas neste mês.'; cats.append(li); }
    for (const [name, total] of sorted) {
      const li = document.createElement('li');
      const line = document.createElement('div'); line.className = 'line';
      const a = document.createElement('span'); a.textContent = name;
      const b = document.createElement('span'); b.textContent = brl.format(total);
      line.append(a, b);
      const bar = document.createElement('div'); bar.className = 'bar';
      const i = document.createElement('i');

      const targetWidth = (out ? (total / out) * 100 : 0) + '%';
      i.style.width = '0%';
      requestAnimationFrame(() => requestAnimationFrame(() => {
        i.style.width = targetWidth;
      }));

      bar.append(i);
      li.append(line, bar);
      cats.append(li);
    }

    const budgetList = $('budget-list');
    if (budgetList) {
      budgetList.replaceChildren();
      if (!budgetsMap.size) {
        const li = document.createElement('li');
        li.textContent = 'Nenhuma meta definida para este mês.';
        budgetList.append(li);
      } else {
        for (const [key, b] of budgetsMap.entries()) {
          const kind = classifyCategoryKind(b.category, catKindSeen);
          const isIncomeKind = kind === 'income';
          const spent = isIncomeKind
            ? (incByCatLower[key] || 0)
            : (byCat[b.category] ?? byCatLower[key] ?? 0);
          const tag = isIncomeKind ? 'Receita' : kind === 'transfer' ? 'Transferência' : kind === 'other' ? 'Outros' : 'Despesa';
          const li = document.createElement('li');
          const span = document.createElement('span');
          const pct = b.limit > 0 ? Math.round((spent / b.limit) * 100) : 0;
          span.textContent = `${b.category} (${tag}): ${brl.format(spent)} / ${brl.format(b.limit)} (${pct}%)`;
          if (!isIncomeKind && spent > b.limit) span.className = 'out';
          else if (isIncomeKind && spent >= b.limit) span.className = 'in';
          li.append(span);
          budgetList.append(li);
        }
      }
    }
  }

  if ($('filter-q')) $('filter-q').oninput = () => render(allDecryptedTxs);
  if ($('filter-type')) $('filter-type').onchange = () => render(allDecryptedTxs);

  function downloadFile(filename, mime, content) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  if ($('export-json')) {
    $('export-json').onclick = () => {
      const nb = currentNb();
      const rows = allDecryptedTxs.filter((t) => String(t.date || '').startsWith(month));
      downloadFile(`caderno-${nb ? nb.id : 'export'}-${month}.json`, 'application/json', JSON.stringify({ month, notebook: nb?.name, transactions: rows }, null, 2));
    };
  }

  if ($('export-csv')) {
    $('export-csv').onclick = () => {
      const nb = currentNb();
      const rows = allDecryptedTxs.filter((t) => String(t.date || '').startsWith(month));
      const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
      const lines = ['date,type,amount,category,account,toAccount,description'].concat(
        rows.map((t) => [t.date, t.type, t.amount, t.category, t.account, t.toAccount, t.description].map(esc).join(','))
      );
      downloadFile(`caderno-${nb ? nb.id : 'export'}-${month}.csv`, 'text/csv;charset=utf-8', lines.join('\n'));
    };
  }

  if ($('budget-form')) {
    $('budget-form').onsubmit = async (e) => {
      e.preventDefault();
      $('tx-err').textContent = '';
      try {
        const nb = currentNb();
        const dek = await dekOf(nb);
        const category = $('b-cat').value.trim().slice(0, 40);
        const limit = Math.round(Number($('b-limit').value) * 100) / 100;
        if (!category) throw new Error('Informe a categoria da meta.');
        if (!Number.isFinite(limit) || limit <= 0) throw new Error('Informe um limite maior que zero.');
        const categoryKey = category.toLowerCase();
        const data = await E2EE.encryptJson({ category, limit }, dek);
        await api('/budgets', 'PUT', { notebookId: nb.id, keyVersion: nb.keyVersion, month, categoryKey, data });
        $('b-cat').value = '';
        $('b-limit').value = '';
        await load();
      } catch (err) {
        $('tx-err').textContent = err.message;
      }
    };
  }

  $('tx-form').onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target.elements;
    $('tx-err').textContent = '';
    const typeVal = activePage === 'income' ? 'income' : activePage === 'transfer' ? 'transfer' : 'expense';
    const rawCategory = String(f.category.value || '').trim();
    const category = rawCategory || (typeVal === 'transfer' ? 'Transferência' : '');
    const account = f.account ? String(f.account.value || '').trim().slice(0, 40) : '';
    const toAccount = f.toAccount ? String(f.toAccount.value || '').trim().slice(0, 40) : '';
    const dateVal = String(f.date.value || '').trim();

    if (!category) {
      $('tx-err').textContent = 'A categoria é obrigatória.';
      f.category.focus();
      return;
    }
    if (!isRealDateStr(dateVal)) {
      $('tx-err').textContent = 'Informe uma data de calendário válida.';
      f.date.focus();
      return;
    }
    try {
      const nb = currentNb();
      const dek = await dekOf(nb);
      const amount = Math.round(Number(f.amount.value) * 100) / 100;
      if (!Number.isFinite(amount) || amount <= 0) throw new Error('Informe um valor maior que zero.');
      const payloadObj = {
        type: typeVal,
        amount,
        category: category.slice(0, 40),
        ...(account && { account }),
        ...(toAccount && { toAccount }),
        description: String(f.description.value || '').trim().slice(0, 120),
      };
      const data = await E2EE.encryptJson(payloadObj, dek);

      if (editingTxId) {
        await api(`/transactions/${editingTxId}`, 'PUT', {
          notebookId: nb.id,
          keyVersion: nb.keyVersion,
          date: dateVal,
          data,
        });
        cancelEdit();
      } else {
        const rawInst = String(f.installments ? f.installments.value : '').trim();
        const hasInstallments = rawInst.length > 0;
        const isRecurring = Boolean(f.recurring && f.recurring.checked) || hasInstallments;
        if (isRecurring) {
          await api('/recurring', 'POST', {
            notebookId: nb.id,
            keyVersion: nb.keyVersion,
            startDate: dateVal,
            data,
            totalMonths: hasInstallments ? Number(rawInst) : null,
          });
        } else {
          await api('/transactions', 'POST', { notebookId: nb.id, keyVersion: nb.keyVersion, date: dateVal, data });
        }
        f.amount.value = '';
        f.category.value = '';
        if (f.account) f.account.value = '';
        if (f.toAccount) f.toAccount.value = '';
        f.description.value = '';
        if (f.installments) f.installments.value = '';
        if (f.recurring) f.recurring.checked = false;
      }
      month = dateVal.slice(0, 7);
      await load();
    } catch (err) {
      $('tx-err').textContent = err.message;
    }
  };

  syncTransferField(activePage);
  api('/me').then((r) => { showAuth(); $('a-user').value = r.username; $('a-err').textContent = 'Digite sua senha para desbloquear seus dados.'; }).catch(showAuth);
})();