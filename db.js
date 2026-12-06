const { createClient } = require('@libsql/client');
const path = require('path');
const fs = require('fs');
const { migrate, LATEST } = require('./migrations');

// Abre (e migra) o banco usando @libsql/client.
// Suporta Turso (TURSO_DATABASE_URL + TURSO_AUTH_TOKEN) ou arquivo local / ':memory:'.
async function openDatabase(file = path.join(__dirname, 'data', 'financas.db')) {
  const tursoUrl = process.env.TURSO_DATABASE_URL;
  let db;

  if (tursoUrl) {
    db = createClient({
      url: tursoUrl,
      authToken: process.env.TURSO_AUTH_TOKEN,
    });
  } else {
    const onDisk = file !== ':memory:';
    if (onDisk) fs.mkdirSync(path.dirname(file), { recursive: true });
    db = createClient({
      url: file === ':memory:' ? ':memory:' : `file:${file}`,
    });
  }

  await db.execute('PRAGMA foreign_keys = ON');
  await migrate(db);

  const fkRes = await db.execute('PRAGMA foreign_keys');
  const fkVal = Number(fkRes.rows?.[0]?.foreign_keys ?? fkRes.rows?.[0]?.[0] ?? 0);
  if (fkVal !== 1) throw new Error('foreign_keys não ficou ativo');

  return db;
}

module.exports = { openDatabase, LATEST };