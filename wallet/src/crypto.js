// Keys + JWS helpers matching the protocol (v2 §2). Wallet keys are
// `rsa3072-pss-sha256` (RSASSA-PSS, 3072-bit, SHA-256, 32-byte salt; JWS alg
// PS256): Electron's crypto has no ML-DSA, and WebCrypto has RSA-PSS
// everywhere. A public key is the typed string
// `rsa3072-pss-sha256:<base64url modulus>`, carried as `x` beside the private
// JWK. JWS: base64url signatures over utf8(header.payload); the registry
// API's request proof (registry-api-v1 §3.2) pins its own typ.
const { webcrypto: crypto } = require('node:crypto');
const { createHash, createPublicKey, verify: nodeVerify, constants } = require('node:crypto');

const ALGORITHM = 'rsa3072-pss-sha256';
const JWS_ALG = 'PS256';
const RSA = { name: 'RSA-PSS', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };

const b64uj = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const HDR = b64uj({ alg: JWS_ALG, typ: 'JWT' });
const PROOF_TYP = 'browserid-registry-proof-v1';
const nowS = () => Math.floor(Date.now() / 1000);
const randHex = (n = 16) =>
  [...crypto.getRandomValues(new Uint8Array(n))].map((b) => b.toString(16).padStart(2, '0')).join('');

// Extractable keys — the app persists them (encrypted at rest via the OS
// keychain, see store.js).
async function generateKey() {
  const kp = await crypto.subtle.generateKey(RSA, true, ['sign', 'verify']);
  const privJwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
  return { privJwk, x: `${ALGORITHM}:${privJwk.n}` };
}

// `privJwk` may carry the wallet's own `x` (the typed public key) beside the
// JWK members; only the RSA members are imported.
async function importPriv(privJwk) {
  const { kty, n, e, d, p, q, dp, dq, qi } = privJwk;
  if (kty !== 'RSA') throw new Error('not an RSA key (a protocol v1 wallet key?): sign in again');
  return crypto.subtle.importKey('jwk', { kty, n, e, d, p, q, dp, dq, qi }, { name: 'RSA-PSS', hash: 'SHA-256' }, false, ['sign']);
}

// `header` is a base64url JWS header; its `alg` must be this key's (PS256).
async function signJws(privJwk, header, claims) {
  const key = await importPriv(privJwk);
  const payload = b64uj(claims);
  const sig = Buffer.from(
    await crypto.subtle.sign({ name: 'RSA-PSS', saltLength: 32 }, key, new TextEncoder().encode(`${header}.${payload}`))
  ).toString('base64url');
  return `${header}.${payload}.${sig}`;
}

const jws = (privJwk, claims) => signJws(privJwk, HDR, claims);

const decodeJws = (j) => JSON.parse(Buffer.from(j.split('.')[1], 'base64url').toString());

// Synchronous JWS check against a typed public key `x`: true iff the header
// names that key's algorithm and the signature covers `header.payload` under
// it. Used to refuse a stored grant the config key never signed (audit
// 2026-11 D12).
function verifyJws(j, x) {
  try {
    const parts = String(j).split('.');
    if (parts.length !== 3) return false;
    const [alg, n] = String(x).split(':');
    if (alg !== ALGORITHM || Buffer.from(n, 'base64url').length !== 384) return false;
    if (JSON.parse(Buffer.from(parts[0], 'base64url').toString()).alg !== JWS_ALG) return false;
    const key = createPublicKey({ key: { kty: 'RSA', n, e: 'AQAB' }, format: 'jwk' });
    return nodeVerify('sha256', Buffer.from(`${parts[0]}.${parts[1]}`),
      { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, Buffer.from(parts[2], 'base64url'));
  } catch {
    return false;
  }
}

const sha256b64u = (s) => createHash('sha256').update(s).digest('base64url');

// kid = base64url(SHA-256(typed public key)) (registry-api-v1 §4.4), from
// a key's `x` or a cert's `public-key` claim.
const kidOf = (x) => createHash('sha256').update(String(x), 'utf8').digest('base64url');

// A registry request proof (registry-api-v1 §4.4): htm/htu/iat/jti, `bh`
// binding the body when one is given, `kid` naming the signing key.
function proof(privJwk, method, htu, { body = null, jti = null, x } = {}) {
  const claims = { htm: method, htu, iat: nowS(), jti: jti || randHex(12) };
  if (body !== null && body !== undefined) claims.bh = sha256b64u(body);
  return signJws(privJwk, b64uj({ alg: JWS_ALG, typ: PROOF_TYP, kid: kidOf(x) }), claims);
}

module.exports = { generateKey, importPriv, jws, signJws, verifyJws, proof, kidOf, decodeJws, nowS, randHex, sha256b64u, ALGORITHM, JWS_ALG };
