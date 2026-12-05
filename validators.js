const { AppError } = require('./repositories');

const bad = (msg) => new AppError(400, msg);
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;

function isRealDate(s) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(s || ''));
  if (!m) return false;
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  if (mo < 1 || mo > 12 || d < 1 || d > 31) return false;
  const t = new Date(Date.UTC(y, mo - 1, d));
  return t.getUTCFullYear() === y && t.getUTCMonth() === mo - 1 && t.getUTCDate() === d;
}

module.exports = {
  isRealDate,
  username(v, strictFormat = true) {
    const u = String(v || '').trim().toLowerCase();
    if (!/^[a-z0-9_.-]{3,32}$/.test(u)) throw bad(strictFormat ? 'Usuário: 3 a 32 caracteres (letras, números, _ . -).' : 'Usuário inválido.');
    return u;
  },
  int(v, name, min, max) {
    const n = Number(v);
    if (!Number.isInteger(n) || n < min || n > max) throw bad(`Valor inválido: ${name}.`);
    return n;
  },
  blob(v, name, { len, min = 1, max = 100000 } = {}) {
    if (typeof v !== 'string' || !B64.test(v) || (len ? v.length !== len : v.length < min || v.length > max)) throw bad(`Campo inválido: ${name}.`);
    return v;
  },
  data(v) { return module.exports.blob(v, 'data', { min: 40, max: 8192 }); },
  date(v) {
    const s = String(v || '');
    if (!isRealDate(s)) throw bad('Data inválida.');
    return s;
  },
  yearMonth(v) {
    const s = String(v || '');
    const m = /^(\d{4})-(0[1-9]|1[0-2])$/.exec(s);
    if (!m) throw bad('Mês inválido.');
    const y = Number(m[1]);
    const mo = Number(m[2]);
    const t = new Date(Date.UTC(y, mo - 1, 1));
    if (t.getUTCFullYear() !== y || t.getUTCMonth() !== mo - 1) throw bad('Mês inválido.');
    return s;
  },
  ruleStatus(v) {
    const s = String(v || '');
    if (!['active', 'paused', 'cancelled'].includes(s)) throw bad('Status de recorrência inválido.');
    return s;
  },
  categoryKey(v) {
    const s = String(v || '').trim().toLowerCase();
    if (!s || s.length > 64) throw bad('Categoria de orçamento inválida.');
    return s;
  },
  list(v, name, max) {
    if (!Array.isArray(v) || v.length > max) throw bad(`Lista inválida: ${name}.`);
    return v.map((x) => { if (!x || typeof x !== 'object') throw bad(`Item inválido em ${name}.`); return x; });
  },
  notebookBlobs(b) {
    if (!b || typeof b !== 'object') throw bad('Caderno inválido.');
    return {
      nameEnc: module.exports.blob(b.nameEnc, 'nameEnc', { min: 40, max: 400 }),
      wrappedDek: module.exports.blob(b.wrappedDek, 'wrappedDek', { len: 124 }),
    };
  },
  changePasswordPayload(b) {
    if (!b || typeof b !== 'object') throw bad('Dados inválidos para troca de senha.');
    return {
      currentAuthKey: module.exports.blob(b.currentAuthKey, 'currentAuthKey', { len: 44 }),
      salt: module.exports.blob(b.salt, 'salt', { len: 24 }),
      kdfIter: module.exports.int(b.kdfIter, 'kdfIter', 100000, 5000000),
      authKey: module.exports.blob(b.authKey, 'authKey', { len: 44 }),
      wrappedKey: module.exports.blob(b.wrappedKey, 'wrappedKey', { len: 80 }),
    };
  },
};