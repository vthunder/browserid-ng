// Unit test for the wallet's crypto lane (no Electron, no network):
// protocol JWS shape + the registry-API request proof (§3.2). Run with
// `npm test`.
import { createRequire } from 'node:module';
import { webcrypto } from 'node:crypto';
import assert from 'node:assert/strict';

const require = createRequire(import.meta.url);
const { generateKey, jws, proof, kidOf, decodeJws, sha256b64u } = require('./crypto.js');

const b64ud = (s) => Buffer.from(s, 'base64url');

async function importPub(x) {
  const [alg, n] = x.split(':');
  assert.equal(alg, 'rsa3072-pss-sha256');
  assert.equal(b64ud(n).length, 384);
  return webcrypto.subtle.importKey('jwk', { kty: 'RSA', n, e: 'AQAB' }, { name: 'RSA-PSS', hash: 'SHA-256' }, false, ['verify']);
}

async function verifyJws(token, x) {
  const [h, p, sig] = token.split('.');
  return webcrypto.subtle.verify(
    { name: 'RSA-PSS', saltLength: 32 },
    await importPub(x),
    b64ud(sig),
    new TextEncoder().encode(`${h}.${p}`)
  );
}

// Protocol JWS: fixed {alg:PS256, typ:JWT} header, verifiable signature.
{
  const kp = await generateKey();
  const token = await jws(kp.privJwk, { hello: 'world', exp: 123 });
  const header = JSON.parse(b64ud(token.split('.')[0]).toString());
  assert.deepEqual(header, { alg: 'PS256', typ: 'JWT' });
  assert.equal(decodeJws(token).hello, 'world');
  assert.equal(await verifyJws(token, kp.x), true);
  const other = await generateKey();
  assert.equal(await verifyJws(token, other.x), false);
  console.log('✓ protocol jws: header pinned, sign/verify round-trips');
}

// Registry request proof (registry-api-v1 §4.4): its OWN typ (domain
// separation), kid naming the key, htm/htu/iat/jti, bh binding a body.
{
  const kp = await generateKey();
  const p = await proof(kp.privJwk, 'POST', 'https://registry.example/api/v1/login', { body: '{"a":1}', x: kp.x });
  const header = JSON.parse(b64ud(p.split('.')[0]).toString());
  assert.deepEqual(header, { alg: 'PS256', typ: 'browserid-registry-proof-v1', kid: kidOf(kp.x) });
  const claims = decodeJws(p);
  assert.equal(claims.htm, 'POST');
  assert.equal(claims.htu, 'https://registry.example/api/v1/login');
  assert.equal(claims.bh, sha256b64u('{"a":1}'));
  assert.ok(claims.jti.length >= 16 && Math.abs(claims.iat - Date.now() / 1000) < 5);
  assert.equal(await verifyJws(p, kp.x), true);
  // A GET / possession proof carries no bh; jti is fresh per proof unless pinned.
  const p2 = await proof(kp.privJwk, 'GET', 'https://registry.example/api/v1/requests', { x: kp.x });
  assert.equal(decodeJws(p2).bh, undefined);
  assert.notEqual(decodeJws(p2).jti, claims.jti);
  const p3 = await proof(kp.privJwk, 'GET', 'https://registry.example/api/v1/requests', { x: kp.x, jti: 'shared' });
  assert.equal(decodeJws(p3).jti, 'shared');
  console.log('✓ registry proof: typ + kid pinned, bh binds the body, fresh jti');
}

console.log('ceremony unit tests OK');
