const { DatabaseSync } = require('node:sqlite');
const path = require('path');
const fs = require('fs');
const { migrate, LATEST } = require('./migrations');

// Abre (e migra) o banco. `file` pode ser ':memory:' (testes).
function openDatabase(file = path.join(__dirname, 'data', 'financas.db')) {
  const onDisk = file !== ':memory:';
  if (onDisk) fs.mkdirSync(path.dirname(file), { recursive: true });
  const db = new DatabaseSync(file);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');

  const version = db.prepare('PRAGMA user_version').get().user_version;
  if (onDisk && version < LATEST && fs.statSync(file).size > 0) {
    // Backup consistente antes de migrar (o WAL é incorporado ao arquivo principal primeiro).
    db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    fs.copyFileSync(file, `${file}.pre-v${LATEST}.bak`);
  }
  migrate(db);
  if (db.prepare('PRAGMA foreign_keys').get().foreign_keys !== 1) throw new Error('foreign_keys não ficou ativo');
  return db;
}

module.exports = { openDatabase };
