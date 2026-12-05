// 002 — Esquema consolidado: constraints/FKs/índices, notebook_id obrigatório (com backfill),
// chaves públicas por usuário, DEK selada por membro, nome do caderno cifrável.
// Procedimento "recriar tabela" do SQLite (foreign_keys=OFF, tudo numa transação).
// Roda como migração SEM senha: o que exige a senha do usuário (gerar o par de chaves,
// re-selar DEKs, cifrar nomes, adotar linhas órfãs) é concluído no PRIMEIRO LOGIN de cada
// usuário (ver repositories/users.js -> upgradeLegacy).
const B64 = (col) => `${col} NOT GLOB '*[^A-Za-z0-9+/=]*'`;
const ISO_DATE = (col) => `${col} GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]-[0-3][0-9]' AND date(${col}) IS ${col}`;

function preflight(db) {
  const bad = (sql) => db.prepare(sql).all().map((r) => r.id);
  const problems = [];
  const t = bad(`SELECT id FROM transactions WHERE NOT (date GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]-[0-3][0-9]' AND date(date) IS date)`);
  if (t.length) problems.push(`transactions com data inválida (ids: ${t.join(', ')})`);
  const r = bad(`SELECT id FROM recurring_rules WHERE NOT (start_date GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]-[0-3][0-9]' AND date(start_date) IS start_date) OR (total_months IS NOT NULL AND total_months <= 0)`);
  if (r.length) problems.push(`recurring_rules com start_date/total_months inválidos (ids: ${r.join(', ')})`);
  const u = bad(`SELECT id FROM users WHERE length(salt) <> 24 OR length(wrapped_key) <> 80 OR username <> lower(username) OR length(username) NOT BETWEEN 3 AND 32`);
  if (u.length) problems.push(`users com username/salt/wrapped_key fora do formato (ids: ${u.join(', ')})`);
  if (problems.length) {
    throw new Error('Migração 002 abortada (nada foi alterado). Corrija antes de continuar:\n - ' + problems.join('\n - '));
  }
}

module.exports = {
  name: 'constraints-chaves-privacidade',
  up(db) {
    preflight(db);

    for (const i of ['idx_tx_user_date', 'idx_tx_notebook_date', 'idx_members_user', 'idx_rec_notebook']) {
      db.exec(`DROP INDEX IF EXISTS ${i}`);
    }
    for (const t of ['users', 'notebooks', 'notebook_members', 'transactions', 'recurring_rules']) {
      db.exec(`ALTER TABLE ${t} RENAME TO _old_${t}`);
    }

    db.exec(`
CREATE TABLE users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE
    CHECK (length(username) BETWEEN 3 AND 32 AND username = lower(username) AND username NOT GLOB '*[^a-z0-9_.-]*'),
  salt TEXT NOT NULL CHECK (length(salt) = 24 AND ${B64('salt')}),
  wrapped_key TEXT NOT NULL CHECK (length(wrapped_key) = 80 AND ${B64('wrapped_key')}),
  public_key TEXT CHECK (public_key IS NULL OR (length(public_key) = 44 AND ${B64('public_key')})),
  wrapped_private_key TEXT CHECK (wrapped_private_key IS NULL OR (length(wrapped_private_key) = 80 AND ${B64('wrapped_private_key')})),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  CHECK ((public_key IS NULL) = (wrapped_private_key IS NULL))
);

CREATE TABLE notebooks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  name_enc TEXT CHECK (name_enc IS NULL OR (length(name_enc) >= 40 AND ${B64('name_enc')})),
  name_legacy TEXT CHECK (name_legacy IS NULL OR length(name_legacy) BETWEEN 1 AND 200),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  CHECK (name_enc IS NOT NULL OR name_legacy IS NOT NULL)
);
CREATE INDEX idx_notebooks_owner ON notebooks(owner_id);

CREATE TABLE notebook_members (
  notebook_id INTEGER NOT NULL REFERENCES notebooks(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('owner', 'member')),
  wrapped_dek TEXT NOT NULL CHECK (${B64('wrapped_dek')}),
  wrap_scheme TEXT NOT NULL DEFAULT 'sealed-x25519-v1'
    CHECK (wrap_scheme IN ('sealed-x25519-v1', 'legacy-owner-kek', 'legacy-share-secret')),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (notebook_id, user_id),
  CHECK ((wrap_scheme = 'sealed-x25519-v1' AND length(wrapped_dek) = 124)
      OR (wrap_scheme <> 'sealed-x25519-v1' AND length(wrapped_dek) = 80))
) WITHOUT ROWID;
CREATE UNIQUE INDEX uq_members_one_owner ON notebook_members(notebook_id) WHERE role = 'owner';
CREATE INDEX idx_members_user ON notebook_members(user_id);

-- Material do esquema legado, necessário só até cada membro fazer o 1º login.
CREATE TABLE legacy_notebook_keys (
  notebook_id INTEGER PRIMARY KEY REFERENCES notebooks(id) ON DELETE CASCADE,
  share_secret TEXT NOT NULL
);

CREATE TABLE transactions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  notebook_id INTEGER NOT NULL REFERENCES notebooks(id) ON DELETE CASCADE,
  date TEXT NOT NULL CHECK (${ISO_DATE('date')}),
  data TEXT NOT NULL CHECK (length(data) >= 40 AND ${B64('data')}),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX idx_tx_notebook_date ON transactions(notebook_id, date);
CREATE INDEX idx_tx_user_date ON transactions(user_id, date);

CREATE TABLE recurring_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  notebook_id INTEGER NOT NULL REFERENCES notebooks(id) ON DELETE CASCADE,
  start_date TEXT NOT NULL CHECK (${ISO_DATE('start_date')}),
  day_of_month INTEGER NOT NULL CHECK (day_of_month BETWEEN 1 AND 28),
  total_months INTEGER CHECK (total_months IS NULL OR total_months > 0),
  generated_thru TEXT CHECK (generated_thru IS NULL OR
    (generated_thru GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]' AND date(generated_thru || '-01') IS generated_thru || '-01')),
  data TEXT NOT NULL CHECK (length(data) >= 40 AND ${B64('data')}),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX idx_rec_notebook_thru ON recurring_rules(notebook_id, generated_thru);
CREATE INDEX idx_rec_user ON recurring_rules(user_id);

-- Linhas sem caderno (usuário legado sem caderno padrão): ficam em quarentena até o 1º login.
CREATE TABLE legacy_pending_transactions (
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  date TEXT NOT NULL, data TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE legacy_pending_rules (
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  start_date TEXT NOT NULL, day_of_month INTEGER NOT NULL, total_months INTEGER,
  generated_thru TEXT, data TEXT NOT NULL, created_at TEXT NOT NULL
);
    `);

    db.exec(`
INSERT INTO users (id, username, salt, wrapped_key, created_at)
  SELECT id, username, salt, wrapped_key, created_at FROM _old_users;

INSERT INTO notebooks (id, owner_id, name_legacy, created_at)
  SELECT id, owner_id, COALESCE(NULLIF(trim(name), ''), 'Caderno'), created_at
  FROM _old_notebooks WHERE owner_id IN (SELECT id FROM users);

INSERT INTO legacy_notebook_keys (notebook_id, share_secret)
  SELECT id, share_secret FROM _old_notebooks WHERE id IN (SELECT id FROM notebooks);

-- Todo caderno passa a ter exatamente 1 membro owner = owner_id (mesmo que o legado estivesse divergente).
INSERT INTO notebook_members (notebook_id, user_id, role, wrapped_dek, wrap_scheme, created_at)
  SELECT id, owner_id, 'owner', wrapped_dek, 'legacy-owner-kek', created_at
  FROM _old_notebooks WHERE id IN (SELECT id FROM notebooks);

INSERT OR IGNORE INTO notebook_members (notebook_id, user_id, role, wrapped_dek, wrap_scheme, created_at)
  SELECT m.notebook_id, m.user_id, 'member', m.wrapped_dek, 'legacy-share-secret', m.created_at
  FROM _old_notebook_members m
  JOIN notebooks n ON n.id = m.notebook_id
  WHERE m.user_id <> n.owner_id AND m.user_id IN (SELECT id FROM users);

-- Backfill de notebook_id: o do próprio registro se existir; senão o caderno padrão (menor id) do usuário.
CREATE TEMP TABLE _tx_map AS
  SELECT t.id, t.user_id, t.date, t.data, t.created_at,
         COALESCE((SELECT n.id FROM notebooks n WHERE n.id = t.notebook_id),
                  (SELECT MIN(n.id) FROM notebooks n WHERE n.owner_id = t.user_id)) AS nb
  FROM _old_transactions t WHERE t.user_id IN (SELECT id FROM users);
INSERT INTO transactions (id, user_id, notebook_id, date, data, created_at)
  SELECT id, user_id, nb, date, data, created_at FROM _tx_map WHERE nb IS NOT NULL;
INSERT INTO legacy_pending_transactions (id, user_id, date, data, created_at)
  SELECT id, user_id, date, data, created_at FROM _tx_map WHERE nb IS NULL;
DROP TABLE _tx_map;

CREATE TEMP TABLE _rule_map AS
  SELECT r.*, COALESCE((SELECT n.id FROM notebooks n WHERE n.id = r.notebook_id),
                       (SELECT MIN(n.id) FROM notebooks n WHERE n.owner_id = r.user_id)) AS nb
  FROM _old_recurring_rules r WHERE r.user_id IN (SELECT id FROM users);
INSERT INTO recurring_rules (id, user_id, notebook_id, start_date, day_of_month, total_months, generated_thru, data, created_at)
  SELECT id, user_id, nb, start_date, day_of_month, total_months, generated_thru, data, created_at FROM _rule_map WHERE nb IS NOT NULL;
INSERT INTO legacy_pending_rules (id, user_id, start_date, day_of_month, total_months, generated_thru, data, created_at)
  SELECT id, user_id, start_date, day_of_month, total_months, generated_thru, data, created_at FROM _rule_map WHERE nb IS NULL;
DROP TABLE _rule_map;

DROP TABLE _old_recurring_rules;
DROP TABLE _old_transactions;
DROP TABLE _old_notebook_members;
DROP TABLE _old_notebooks;
DROP TABLE _old_users;

-- Integridade do owner (criados por último para não atrapalhar a cópia).
CREATE TRIGGER trg_members_role_matches_owner BEFORE INSERT ON notebook_members
WHEN (NEW.role = 'owner') <> (NEW.user_id = (SELECT owner_id FROM notebooks WHERE id = NEW.notebook_id))
BEGIN SELECT RAISE(ABORT, 'role owner deve corresponder a notebooks.owner_id'); END;

CREATE TRIGGER trg_members_owner_immutable BEFORE UPDATE OF role, user_id, notebook_id ON notebook_members
WHEN OLD.role = 'owner'
BEGIN SELECT RAISE(ABORT, 'o membro owner é imutável'); END;

CREATE TRIGGER trg_members_owner_not_deletable BEFORE DELETE ON notebook_members
WHEN OLD.role = 'owner' AND EXISTS (SELECT 1 FROM notebooks WHERE id = OLD.notebook_id)
BEGIN SELECT RAISE(ABORT, 'não é possível remover o owner do caderno'); END;

CREATE TRIGGER trg_notebooks_owner_immutable BEFORE UPDATE OF owner_id ON notebooks
BEGIN SELECT RAISE(ABORT, 'notebooks.owner_id é imutável'); END;
    `);
  },
};
