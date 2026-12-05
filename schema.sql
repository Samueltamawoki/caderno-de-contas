-- Esquema consolidado (user_version = 5). GERADO a partir de migrations/ — não edite à mão (npm run schema).

CREATE TABLE users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE
    CHECK (length(username) BETWEEN 3 AND 32 AND username = lower(username) AND username NOT GLOB '*[^a-z0-9_.-]*'),
  salt TEXT NOT NULL CHECK (length(salt) = 24 AND salt NOT GLOB '*[^A-Za-z0-9+/=]*'),
  wrapped_key TEXT NOT NULL CHECK (length(wrapped_key) = 80 AND wrapped_key NOT GLOB '*[^A-Za-z0-9+/=]*'),
  public_key TEXT CHECK (public_key IS NULL OR (length(public_key) = 44 AND public_key NOT GLOB '*[^A-Za-z0-9+/=]*')),
  wrapped_private_key TEXT CHECK (wrapped_private_key IS NULL OR (length(wrapped_private_key) = 80 AND wrapped_private_key NOT GLOB '*[^A-Za-z0-9+/=]*')),
  created_at TEXT NOT NULL DEFAULT (datetime('now')), kdf TEXT NOT NULL DEFAULT 'scrypt-legacy' CHECK (kdf IN ('scrypt-legacy', 'pbkdf2-sha256-v1')), kdf_iter INTEGER CHECK (kdf_iter IS NULL OR kdf_iter BETWEEN 100000 AND 5000000), auth_hash TEXT CHECK (auth_hash IS NULL OR (length(auth_hash) = 44 AND auth_hash NOT GLOB '*[^A-Za-z0-9+/=]*')),
  CHECK ((public_key IS NULL) = (wrapped_private_key IS NULL))
);

CREATE TABLE notebooks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  name_enc TEXT CHECK (name_enc IS NULL OR (length(name_enc) >= 40 AND name_enc NOT GLOB '*[^A-Za-z0-9+/=]*')),
  name_legacy TEXT CHECK (name_legacy IS NULL OR length(name_legacy) BETWEEN 1 AND 200),
  created_at TEXT NOT NULL DEFAULT (datetime('now')), key_version INTEGER NOT NULL DEFAULT 1 CHECK (key_version >= 1),
  CHECK (name_enc IS NOT NULL OR name_legacy IS NOT NULL)
);

CREATE TABLE notebook_members (
  notebook_id INTEGER NOT NULL REFERENCES notebooks(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('owner', 'member')),
  wrapped_dek TEXT NOT NULL CHECK (wrapped_dek NOT GLOB '*[^A-Za-z0-9+/=]*'),
  wrap_scheme TEXT NOT NULL DEFAULT 'sealed-x25519-v1'
    CHECK (wrap_scheme IN ('sealed-x25519-v1', 'legacy-owner-kek', 'legacy-share-secret')),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (notebook_id, user_id),
  CHECK ((wrap_scheme = 'sealed-x25519-v1' AND length(wrapped_dek) = 124)
      OR (wrap_scheme <> 'sealed-x25519-v1' AND length(wrapped_dek) = 80))
) WITHOUT ROWID;

CREATE TABLE legacy_notebook_keys (
  notebook_id INTEGER PRIMARY KEY REFERENCES notebooks(id) ON DELETE CASCADE,
  share_secret TEXT NOT NULL
);

CREATE TABLE transactions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  notebook_id INTEGER NOT NULL REFERENCES notebooks(id) ON DELETE CASCADE,
  date TEXT NOT NULL CHECK (date GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]-[0-3][0-9]' AND date(date) IS date),
  data TEXT NOT NULL CHECK (length(data) >= 40 AND data NOT GLOB '*[^A-Za-z0-9+/=]*'),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE recurring_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  notebook_id INTEGER NOT NULL REFERENCES notebooks(id) ON DELETE CASCADE,
  start_date TEXT NOT NULL CHECK (start_date GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]-[0-3][0-9]' AND date(start_date) IS start_date),
  day_of_month INTEGER NOT NULL CHECK (day_of_month BETWEEN 1 AND 28),
  total_months INTEGER CHECK (total_months IS NULL OR total_months > 0),
  generated_thru TEXT CHECK (generated_thru IS NULL OR
    (generated_thru GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]' AND date(generated_thru || '-01') IS generated_thru || '-01')),
  data TEXT NOT NULL CHECK (length(data) >= 40 AND data NOT GLOB '*[^A-Za-z0-9+/=]*'),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
, status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'paused', 'cancelled')));

CREATE TABLE legacy_pending_transactions (
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  date TEXT NOT NULL, data TEXT NOT NULL, created_at TEXT NOT NULL
);

CREATE TABLE legacy_pending_rules (
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  start_date TEXT NOT NULL, day_of_month INTEGER NOT NULL, total_months INTEGER,
  generated_thru TEXT, data TEXT NOT NULL, created_at TEXT NOT NULL
);

CREATE TABLE server_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;

CREATE TABLE sessions (
        token_hash TEXT PRIMARY KEY CHECK (length(token_hash) = 44 AND token_hash NOT GLOB '*[^A-Za-z0-9+/=]*'),
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        username TEXT NOT NULL,
        legacy_upgrade INTEGER NOT NULL DEFAULT 0 CHECK (legacy_upgrade IN (0, 1)),
        expires_at INTEGER NOT NULL CHECK (expires_at > 0),
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
      );

CREATE TABLE login_attempts (
        ip TEXT PRIMARY KEY CHECK (length(ip) BETWEEN 1 AND 128),
        attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
        reset_at INTEGER NOT NULL CHECK (reset_at > 0)
      );

CREATE TABLE category_budgets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        notebook_id INTEGER NOT NULL REFERENCES notebooks(id) ON DELETE CASCADE,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
        month TEXT NOT NULL CHECK (length(month) = 7 AND substr(month, 5, 1) = '-' AND month GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]'),
        category_key TEXT NOT NULL CHECK (length(trim(category_key)) BETWEEN 1 AND 64),
        data TEXT NOT NULL CHECK (length(data) BETWEEN 40 AND 8192 AND data NOT GLOB '*[^A-Za-z0-9+/=]*'),
        updated_at TEXT NOT NULL DEFAULT (datetime('now')),
        UNIQUE (notebook_id, month, category_key)
      );

CREATE INDEX idx_notebooks_owner ON notebooks(owner_id);

CREATE UNIQUE INDEX uq_members_one_owner ON notebook_members(notebook_id) WHERE role = 'owner';

CREATE INDEX idx_members_user ON notebook_members(user_id);

CREATE INDEX idx_tx_notebook_date ON transactions(notebook_id, date);

CREATE INDEX idx_tx_user_date ON transactions(user_id, date);

CREATE INDEX idx_rec_notebook_thru ON recurring_rules(notebook_id, generated_thru);

CREATE INDEX idx_rec_user ON recurring_rules(user_id);

CREATE INDEX idx_sessions_expires ON sessions(expires_at);

CREATE INDEX idx_sessions_user ON sessions(user_id);

CREATE INDEX idx_login_attempts_reset ON login_attempts(reset_at);

CREATE INDEX idx_rec_notebook_status ON recurring_rules(notebook_id, status);

CREATE INDEX idx_budgets_notebook_month ON category_budgets(notebook_id, month);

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
