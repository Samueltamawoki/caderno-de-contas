// LEGADO / INTEROPERABILIDADE (esquema v2, criptografia no servidor).
// Desde a migração 003 o servidor NÃO cifra nem decifra dados: isso é feito no navegador (public/e2ee.js,
// mesmos formatos de bytes). Este módulo só é usado por:
//   - repositories/users.js -> legacyLogin: migra contas criadas antes do E2EE (scrypt no servidor), uma única vez;
//   - testes de interoperabilidade e fixtures de bancos antigos.
const crypto = require('crypto');

const SCRYPT = { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const SEAL_INFO = 'caderno/seal/v1';
const PRIVKEY_INFO = 'caderno/user-privkey-wrap/v1';

const deriveKey = (password, salt) => crypto.scryptSync(password, salt, 32, SCRYPT);
const hkdf = (ikm, info, salt = Buffer.alloc(0)) =>
  Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, 32));

// AES-256-GCM, IV aleatório de 96 bits NOVO a cada chamada. Formato: base64(iv|tag|ct).
function encrypt(plain, key) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(plain), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), ct]).toString('base64');
}

// Lança erro se a chave estiver errada ou os dados forem adulterados.
function decrypt(b64, key) {
  const buf = Buffer.from(b64, 'base64');
  if (buf.length < 28) throw new Error('ciphertext curto demais');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, buf.subarray(0, 12));
  decipher.setAuthTag(buf.subarray(12, 28));
  return Buffer.concat([decipher.update(buf.subarray(28)), decipher.final()]);
}

// ---------- X25519 ----------
function generateKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  const jwk = privateKey.export({ format: 'jwk' });
  return { pub: Buffer.from(jwk.x, 'base64url'), priv: Buffer.from(jwk.d, 'base64url') };
}
const publicKeyObject = (pub) =>
  crypto.createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: pub.toString('base64url') }, format: 'jwk' });
const privateKeyObject = (priv, pub) =>
  crypto.createPrivateKey({
    key: { kty: 'OKP', crv: 'X25519', d: priv.toString('base64url'), x: pub.toString('base64url') },
    format: 'jwk',
  });

// Sela `plain` para o dono da chave pública. Só quem tem a chave privada abre.
function sealTo(publicKeyB64, plain) {
  const rpub = Buffer.from(publicKeyB64, 'base64');
  const eph = generateKeyPair();
  const shared = crypto.diffieHellman({
    privateKey: privateKeyObject(eph.priv, eph.pub),
    publicKey: publicKeyObject(rpub),
  });
  const key = hkdf(shared, SEAL_INFO, Buffer.concat([eph.pub, rpub]));
  eph.priv.fill(0);
  shared.fill(0);
  try {
    return Buffer.concat([eph.pub, Buffer.from(encrypt(plain, key), 'base64')]).toString('base64');
  } finally {
    key.fill(0);
  }
}

function openSealed(sealedB64, privateKey, publicKeyB64) {
  const buf = Buffer.from(sealedB64, 'base64');
  const ephPub = buf.subarray(0, 32);
  const shared = crypto.diffieHellman({ privateKey, publicKey: publicKeyObject(ephPub) });
  const key = hkdf(shared, SEAL_INFO, Buffer.concat([ephPub, Buffer.from(publicKeyB64, 'base64')]));
  shared.fill(0);
  try {
    return decrypt(buf.subarray(32).toString('base64'), key);
  } finally {
    key.fill(0);
  }
}

// ---------- Chaves do usuário ----------
function attachKeyPair(masterKey) {
  const { pub, priv } = generateKeyPair();
  const wrapKey = hkdf(masterKey, PRIVKEY_INFO);
  const out = {
    publicKey: pub.toString('base64'),
    wrappedPrivateKey: encrypt(priv, wrapKey),
    privateKey: privateKeyObject(priv, pub),
  };
  wrapKey.fill(0);
  priv.fill(0);
  return out;
}

function newUserKeys(password) {
  const salt = crypto.randomBytes(16);
  const kek = deriveKey(password, salt);
  const masterKey = crypto.randomBytes(32);
  const keys = attachKeyPair(masterKey);
  const out = { salt: salt.toString('base64'), wrappedKey: encrypt(masterKey, kek), masterKey, kek, ...keys };
  return out;
}

// Falha (GCM) se a senha estiver errada. Devolve MK e KEK.
function unlockUser(password, saltB64, wrappedKey) {
  const kek = deriveKey(password, Buffer.from(saltB64, 'base64'));
  return { kek, masterKey: decrypt(wrappedKey, kek) };
}

function unlockPrivateKey(masterKey, publicKeyB64, wrappedPrivateKey) {
  const wrapKey = hkdf(masterKey, PRIVKEY_INFO);
  try {
    const priv = decrypt(wrappedPrivateKey, wrapKey);
    const obj = privateKeyObject(priv, Buffer.from(publicKeyB64, 'base64'));
    priv.fill(0);
    return obj;
  } finally {
    wrapKey.fill(0);
  }
}

// Chave de membro do esquema LEGADO (só usada para migrar). Era derivada de dados
// que ficam no próprio banco -> insegura; mantida apenas para ler bancos antigos.
function legacyMemberKey(shareSecretB64, userSaltB64) {
  return crypto.scryptSync(Buffer.from(shareSecretB64, 'base64'), Buffer.from(userSaltB64, 'base64'), 32,
    { N: 2 ** 14, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
}

module.exports = {
  encrypt, decrypt, deriveKey, hkdf,
  generateKeyPair, sealTo, openSealed,
  newUserKeys, attachKeyPair, unlockUser, unlockPrivateKey, legacyMemberKey,
};
