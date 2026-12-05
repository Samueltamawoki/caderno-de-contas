// Regenera schema.sql a partir das migrações (fonte da verdade): npm run schema
const { openDatabase } = require('../db');
const fs = require('fs');
const path = require('path');
const db = openDatabase(':memory:');
const v = db.prepare('PRAGMA user_version').get().user_version;
const sql = db.prepare("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY CASE type WHEN 'table' THEN 0 WHEN 'index' THEN 1 ELSE 2 END, rowid")
  .all().map((r) => r.sql.trim() + ';').join('\n\n');
fs.writeFileSync(path.join(__dirname, '..', 'schema.sql'),
  `-- Esquema consolidado (user_version = ${v}). GERADO a partir de migrations/ — não edite à mão (npm run schema).\n\n${sql}\n`);
console.log('schema.sql atualizado (versão', v + ')');
