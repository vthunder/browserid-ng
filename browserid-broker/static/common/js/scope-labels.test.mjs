// The reserved `manage:` namespace (core §5, request-kinds README) in the
// wallet-owned label table and in the web wallet's one signer.
//
// Run:  node --test browserid-broker/static/common/js/scope-labels.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const L = require('./scope-labels.js');

const LABEL = 'connect agents for you and set their limits';

test('manage:agents has the fixed label, never the raw name', () => {
  assert.equal(L.label('manage:agents'), LABEL);
  assert.equal(L.label({ scope: 'manage:agents' }), LABEL);
  // Even a malformed entry draws no limits and no raw name on a card.
  assert.equal(L.label({ scope: 'manage:agents', cap: { amount: '5', currency: 'USD' } }), LABEL);
  assert.ok(L.manages(['login', 'manage:agents']));
  assert.ok(!L.manages(['login', 'manage:other']));
});

test('abilities(): each once across sites, in order', () => {
  const grants = [
    { audience: 'https://record.example', scopes: ['manage:agents', 'record:write', 'record:read'] },
    { audience: 'https://relay.example/', scopes: ['manage:agents', 'message'] },
  ];
  assert.deepEqual(L.abilities(grants), [
    'Connect agents for you and set their limits',
    'Make and carry out deals for you',
    'See your deals',
    'Send and receive messages for you',
  ]);
  assert.deepEqual(L.sites(grants), ['record.example', 'relay.example']);
  assert.equal(L.listed(L.sites(grants)), 'record.example and relay.example');
  assert.equal(L.listed(['a', 'b', 'c']), 'a, b and c');
  // No scope is the whole site, and says so.
  assert.deepEqual(L.abilities([{ audience: 'https://shop.example', scopes: [] }]), ['Do anything you can do at shop.example']);
  // Not an https site: shown whole, never as a bare host.
  assert.equal(L.site('http://shop.example'), 'http://shop.example');
  assert.equal(L.site('urn:thing'), 'urn:thing');
  assert.equal(L.site('https://shop.example/path'), 'https://shop.example/path');
});

test('reserved(): one name, bare, never beside as:', () => {
  assert.equal(L.reserved(['login', 'pay:x402']), null);
  assert.equal(L.reserved(['manage:agents', { scope: 'pay:x402', cap: { amount: '5', currency: 'USD' } }]), null);
  assert.equal(L.reserved([{ scope: 'manage:agents' }]), null);
  assert.match(L.reserved(['manage:billing']), /only scope/);
  assert.match(L.reserved(['manage:']), /only scope/);
  assert.match(L.reserved([{ scope: 'manage:agents', mode: 'prompt' }]), /no parameter/);
  assert.match(L.reserved([{ scope: 'manage:agents', cap: { amount: '5', currency: 'USD' } }]), /no parameter/);
  assert.match(L.reserved(['manage:agents', 'as:dan@example.com']), /as: scope/);
});

test('valid(): a requester cannot submit another manage: name or a parameterized marker', () => {
  assert.equal(L.valid('manage:agents'), true);
  assert.equal(L.valid({ scope: 'manage:agents' }), true);
  assert.equal(L.valid('manage:billing'), false);
  assert.equal(L.valid({ scope: 'manage:billing' }), false);
  assert.equal(L.valid({ scope: 'manage:agents', mode: 'auto' }), false);
  assert.equal(L.valid('sign:sbo:post'), true);
});

// wallet-signer.js is a browser script: run it against a stub window.
function loadSigner(table) {
  const window = {
    Keystore: { JWS_ALG: 'EdDSA', sign: async () => 'sig' },
    BrowserIDScopeLabels: table,
  };
  const ctx = vm.createContext({ window, TextEncoder, TextDecoder, btoa, atob, crypto: globalThis.crypto, localStorage: { getItem: () => null }, Promise });
  vm.runInContext(readFileSync(join(here, 'wallet-signer.js'), 'utf8'), ctx);
  return window.WalletSigner;
}
const warrant = (scopes) => ({ typ: 'browserid-warrant-v2', grantor: 'dan@example.com', grantee: 'manager@example.com', audience: 'https://shop.example', scopes });

test('the web signer signs a bare marker and refuses the rest of manage:', async () => {
  const S = loadSigner(L);
  assert.match(await S.signJws({}, warrant(['manage:agents', 'pay:x402'])), /\.sig$/);
  assert.match(await S.signJws({}, warrant(['login'])), /\.sig$/);
  await assert.rejects(S.signJws({}, warrant(['manage:billing'])), /refusing to sign/);
  await assert.rejects(S.signJws({}, warrant([{ scope: 'manage:agents', mode: 'auto' }])), /refusing to sign/);
  await assert.rejects(S.signJws({}, warrant(['manage:agents', 'as:dan@example.com'])), /refusing to sign/);
  // Not a warrant: the rule does not apply.
  assert.match(await S.signJws({}, { aud: 'https://shop.example' }), /\.sig$/);
});

test('a page with no label table must not sign the marker', async () => {
  const S = loadSigner(undefined);
  await assert.rejects(S.signJws({}, warrant(['manage:agents'])), /no label/);
  assert.match(await S.signJws({}, warrant(['login'])), /\.sig$/);
});

test('a paymaster grant reads in plain words', () => {
  assert.equal(L.label({ scope: 'pay:charge', cap: { amount: '200', currency: 'USD', window: 'P1M' } }),
    'pay for your deals when the work is done, never more than $200.00 every month');
  assert.equal(L.label('pay:read'), 'see your balance and anything that needs you');
  assert.equal(L.label('pay:fund'), 'add test credit to your account');
  assert.equal(L.label('record:write'), 'make and carry out deals for you');
  assert.equal(L.label('record:read'), 'see your deals');
  assert.equal(L.label({ scope: 'pay:x402', cap: { amount: '5', currency: 'USD' } }), 'spend up to $5.00 in total over x402');
});
