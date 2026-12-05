// Criptografia ponta a ponta (E2EE) do Caderno de Contas — roda no NAVEGADOR (WebCrypto).
// O servidor só recebe: salt, chave pública, chave de autenticação (derivada) e blobs cifrados.
//
//   senha --PBKDF2-SHA256(salt, N)--> raiz --HKDF--> KEK  (abre users.wrapped_key = MK)
//                                          \--HKDF--> authKey (única coisa de "senha" que o servidor vê)
//   MK --HKDF--> chave que cifra a chave privada X25519 do usuário
//   DEK (por caderno, aleatória) é "selada" (X25519 + HKDF + AES-GCM) para a chave pública de cada membro.
//
// Formatos de bytes IDÊNTICOS aos do esquema v2 (crypto-utils.js): AES-GCM = base64(iv|tag|ct) e
// selo = base64(eph_pub|iv|tag|ct). Por isso os dados já gravados continuam legíveis.
//
// Requer contexto seguro (HTTPS ou localhost) e X25519 no WebCrypto (Chrome 133+, Firefox 130+, Safari 17+).
(function (root, factory) {
  const api = factory(root.crypto || globalThis.crypto);
  if (typeof module === 'object' && module.exports) module.exports = api; else root.E2EE = api;
})(typeof self !== 'undefined' ? self : globalThis, function (webcrypto) {
  'use strict';
  const subtle = webcrypto.subtle;
  const te = new TextEncoder();
  const td = new TextDecoder();
  const DEFAULT_ITERATIONS = 600000; // PBKDF2-HMAC-SHA256 (recomendação OWASP)
  const INFO = {
    seal: 'caderno/seal/v1',
    priv: 'caderno/user-privkey-wrap/v1',
    kek: 'caderno/kek/v2',
    auth: 'caderno/auth/v2',
  };

  // ---------- bytes / base64 ----------
  const random = (n) => webcrypto.getRandomValues(new Uint8Array(n));
  const toB64 = (u8) => {
    let s = '';
    for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
    return btoa(s);
  };
  const fromB64 = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  const toB64url = (u8) => toB64(u8).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const fromB64url = (s) => fromB64(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
  const concat = (...parts) => {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  };

  // ---------- AES-256-GCM: base64(iv|tag|ct); IV aleatório NOVO a cada chamada ----------
  async function aesEncrypt(plain, keyBytes) {
    const iv = random(12);
    const key = await subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
    const out = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, key, plain)); // ct|tag
    return toB64(concat(iv, out.subarray(out.length - 16), out.subarray(0, out.length - 16)));
  }

  // Lança erro se a chave estiver errada ou os dados forem adulterados.
  async function aesDecrypt(b64, keyBytes) {
    const buf = fromB64(b64);
    if (buf.length < 28) throw new Error('ciphertext curto demais');
    const key = await subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);
    const pt = await subtle.decrypt({ name: 'AES-GCM', iv: buf.subarray(0, 12) }, key, concat(buf.subarray(28), buf.subarray(12, 28)));
    return new Uint8Array(pt);
  }

  async function hkdf(ikm, info, salt = new Uint8Array(0)) {
    const k = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    return new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: te.encode(info) }, k, 256));
  }

  // ---------- senha -> KEK + chave de autenticação ----------
  async function deriveFromPassword(password, saltB64, iterations = DEFAULT_ITERATIONS) {
    const pk = await subtle.importKey('raw', te.encode(String(password).normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
    const root = new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: fromB64(saltB64), iterations }, pk, 256));
    const kek = await hkdf(root, INFO.kek);
    const auth = await hkdf(root, INFO.auth);
    root.fill(0);
    return { kek, authKey: toB64(auth) };
  }

  // ---------- X25519 ----------
  async function generateKeyPair() {
    const kp = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
    const pub = new Uint8Array(await subtle.exportKey('raw', kp.publicKey));
    const jwk = await subtle.exportKey('jwk', kp.privateKey);
    return { pub, priv: fromB64url(jwk.d) };
  }
  const importPublic = (pub) => subtle.importKey('raw', pub, { name: 'X25519' }, true, []);
  const importPrivate = (priv, pub) =>
    subtle.importKey('jwk', { kty: 'OKP', crv: 'X25519', d: toB64url(priv), x: toB64url(pub) }, { name: 'X25519' }, false, ['deriveBits']);

  // Sela `plain` para o dono da chave pública. Só quem tem a chave privada abre.
  async function sealTo(publicKeyB64, plain) {
    const rpub = fromB64(publicKeyB64);
    if (rpub.length !== 32) throw new Error('chave pública inválida');
    const eph = await generateKeyPair();
    const ephPriv = await importPrivate(eph.priv, eph.pub);
    eph.priv.fill(0);
    const shared = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: await importPublic(rpub) }, ephPriv, 256));
    const key = await hkdf(shared, INFO.seal, concat(eph.pub, rpub));
    shared.fill(0);
    const out = toB64(concat(eph.pub, fromB64(await aesEncrypt(plain, key))));
    key.fill(0);
    return out;
  }

  async function openSealed(sealedB64, privateKey, publicKeyB64) {
    const buf = fromB64(sealedB64);
    const ephPub = buf.subarray(0, 32);
    const shared = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: await importPublic(ephPub) }, privateKey, 256));
    const key = await hkdf(shared, INFO.seal, concat(ephPub, fromB64(publicKeyB64)));
    shared.fill(0);
    try { return await aesDecrypt(toB64(buf.subarray(32)), key); } finally { key.fill(0); }
  }

  // ---------- conta ----------
  async function createAccount(password, iterations = DEFAULT_ITERATIONS) {
    const salt = toB64(random(16));
    const { kek, authKey } = await deriveFromPassword(password, salt, iterations);
    const masterKey = random(32);
    const { pub, priv } = await generateKeyPair();
    const wrappedPrivateKey = await aesEncrypt(priv, await hkdf(masterKey, INFO.priv));
    const publicKey = toB64(pub);
    const session = { masterKey, publicKey, privateKey: await importPrivate(priv, pub) };
    priv.fill(0);
    const wrappedKey = await aesEncrypt(masterKey, kek);
    kek.fill(0);
    return { payload: { salt, kdfIter: iterations, authKey, wrappedKey, publicKey, wrappedPrivateKey }, session };
  }

  async function unlockWithMasterKey(masterKey, { publicKey, wrappedPrivateKey }) {
    const priv = await aesDecrypt(wrappedPrivateKey, await hkdf(masterKey, INFO.priv));
    const privateKey = await importPrivate(priv, fromB64(publicKey));
    priv.fill(0);
    return { masterKey, publicKey, privateKey };
  }

  async function unlockAccount(kek, bundle) {
    return unlockWithMasterKey(await aesDecrypt(bundle.wrappedKey, kek), bundle);
  }

  // Re-embrulha a MK (que NÃO muda) com a nova KEK derivada da nova senha.
  async function rewrapForPassword(password, masterKey, iterations = DEFAULT_ITERATIONS) {
    const iter = Number.isInteger(iterations) && iterations > 0 ? iterations : DEFAULT_ITERATIONS;
    const salt = toB64(random(16));
    const { kek, authKey } = await deriveFromPassword(password, salt, iter);
    const wrappedKey = await aesEncrypt(masterKey, kek);
    kek.fill(0);
    return { salt, kdfIter: iter, authKey, wrappedKey };
  }

  // ---------- cadernos e dados ----------
  const newDek = () => random(32);
  const encryptText = (text, key) => aesEncrypt(te.encode(text), key);
  const decryptText = async (b64, key) => td.decode(await aesDecrypt(b64, key));
  const encryptJson = (obj, key) => aesEncrypt(te.encode(JSON.stringify(obj)), key);
  const decryptJson = async (b64, key) => JSON.parse(td.decode(await aesDecrypt(b64, key)));

  async function createNotebook(name, publicKeyB64) {
    const dek = newDek();
    return { dek, nameEnc: await encryptText(name, dek), wrappedDek: await sealTo(publicKeyB64, dek) };
  }

  return {
    DEFAULT_ITERATIONS, toB64, fromB64, random,
    aesEncrypt, aesDecrypt, hkdf, deriveFromPassword,
    sealTo, openSealed,
    createAccount, unlockAccount, unlockWithMasterKey, rewrapForPassword,
    newDek, encryptText, decryptText, encryptJson, decryptJson, createNotebook,
  };
});