// The reserved `manage:` namespace in the native wallet (core §5,
// request-kinds README): the warrant lane and the consent bridge sign
// `manage:agents` only bare and only with a label for it.
//
//   node --test wallet/test/manage_scope.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

process.env.WALLET_BROKER = 'http://127.0.0.1:1';
const require = createRequire(import.meta.url);
const request = require('../src/request');
const AUD = 'https://shop.example';

test('reservedRefusal: one name, bare, never beside as:', () => {
  assert.equal(request.reservedRefusal(['login', 'sign:sbo:post']), null);
  assert.equal(request.reservedRefusal(['manage:agents', 'pay:x402']), null);
  assert.match(request.reservedRefusal(['manage:billing']), /only scope/);
  assert.match(request.reservedRefusal([{ scope: 'manage:agents', mode: 'auto' }]), /no parameter/);
  assert.match(request.reservedRefusal(['manage:agents', 'as:dan@example.com']), /as: scope/);
});

test('warrant lane refuses another manage: name and a parameterized marker', () => {
  const g = (scopes) => request.normalizeGrants({ grants: [{ audience: AUD, scopes }] });
  assert.ok(g(['manage:agents']));
  assert.equal(g(['manage:billing']), null);
  assert.equal(g([{ scope: 'manage:agents', mode: 'prompt' }]), null);
  assert.equal(g(['manage:agents', 'as:dan@example.com']), null);
});

test('a wallet that cannot load the label table does not sign the marker', () => {
  // A fresh process whose table directory is empty: the fallback labels.
  const empty = mkdtempSync(join(tmpdir(), 'wallet-nolabels-'));
  const src = fileURLToPath(new URL('../src/request.js', import.meta.url));
  const out = execFileSync(process.execPath, ['-e', `
    const r = require(${JSON.stringify(src)});
    console.log(JSON.stringify([
      r.reservedRefusal(['manage:agents']),
      r.normalizeGrants({ grants: [{ audience: ${JSON.stringify(AUD)}, scopes: ['manage:agents'] }] }),
      !!r.normalizeGrants({ grants: [{ audience: ${JSON.stringify(AUD)}, scopes: ['sign:sbo:post'] }] }),
    ]));`], { env: { ...process.env, WALLET_SBO_DIR: empty }, encoding: 'utf8' });
  const [why, grants, plain] = JSON.parse(out.trim().split('\n').pop());
  assert.match(why, /no label/);
  assert.equal(grants, null);
  assert.equal(plain, true);
});
