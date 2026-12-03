/**
 * Connection warrants end to end (spec §5/§6.4/§6.5/§7.5, bean aaka):
 * a credential-less gate; the OWNER shares to the MEMBER's email at the
 * broker's authoring consent card; the MEMBER connects through a simulated
 * OAuth host and approves the CONNECTION consent card; a real tool call runs
 * attributed to the member under the owner's grant, scoped to S ∩ S′; then
 * both revocation axes — the member kills their own connection (and can
 * reconnect), the owner kills the member's access entirely.
 *
 * Both consent cards are driven in a REAL browser: keystore config-cert
 * self-heal + client-side browserid-warrant-v2 signing included.
 */
import { test, expect } from '@playwright/test';
import { DialogPage } from '../pages/dialog';
import { spawn, type ChildProcess } from 'node:child_process';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { createHash, randomBytes } from 'node:crypto';
import { join } from 'node:path';

const baseUrl = process.env.BROKER_URL || 'http://localhost:3000';
// All three listeners bind port 0 (OS-assigned); fixed ports in the
// ephemeral range collided in CI (EADDRINUSE, bean wj5t).
let GATE = '';
let ADMIN = '';
let REDIRECT = '';

async function createAccount(request: any) {
  const email = `share-${Date.now()}-${Math.floor(Math.random() * 1e6)}@example.test`;
  const pass = 'Password123!';
  await request.post(`${baseUrl}/wsapi/stage_signin_code`, { data: { email, pass } });
  const pending = await (
    await request.get(`${baseUrl}/wsapi/test/pending_verification?email=${encodeURIComponent(email)}&type=signin_code`)
  ).json();
  await request.post(`${baseUrl}/wsapi/complete_signin_code`, { data: { email, token: pending.code } });
  return { email, pass };
}

async function signIn(page: any, email: string, pass: string) {
  await page.goto(`${baseUrl}/account`);
  await page.fill('#si-email', email);
  await page.click('#si-btn');
  await page.fill('#si-pass', pass);
  await page.click('#si-btn');
  await expect(page.locator('#app')).toBeVisible({ timeout: 10000 });
}

/** Revoke a registry row over the registry API, from the account page's own
 *  session (the browser's login key for the account, enrolled by the sign-in
 *  or the dialog) — what the account page's Revoke button does. */
async function revokeWarrant(page: any, pick: (w: any) => boolean) {
  await page.goto(`${baseUrl}/account`);
  await expect(page.locator('#app')).toBeVisible({ timeout: 10000 });
  const list = await page.evaluate(() => (window as any).Registry.call('GET', '/api/v1/warrants'));
  const row = (list.warrants || []).find(pick);
  expect(row, `no matching warrant row in ${JSON.stringify(list.warrants?.map((w: any) => ({ id: w.id, audience: w.audience, binding: w.binding_id })))}`).toBeTruthy();
  await page.evaluate((id: number) => (window as any).Registry.call('POST', '/api/v1/warrants/revoke', { id }), row.id);
  return row;
}

const pkce = () => {
  const verifier = randomBytes(48).toString('base64url');
  return { verifier, challenge: createHash('sha256').update(verifier, 'ascii').digest('base64url') };
};

let gate: ChildProcess;
let catcher: Server;
let caughtCode: ((code: string) => void) | null = null;

test.beforeAll(async () => {
  // The simulated OAuth host's redirect catcher.
  catcher = createServer((rq, res) => {
    const u = new URL(rq.url || '/', 'http://127.0.0.1');
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end('<title>host callback</title>ok — you can close this tab');
    if (u.pathname === '/cb' && caughtCode) {
      const err = u.searchParams.get('error');
      caughtCode(err ? `ERROR:${err}:${u.searchParams.get('error_description')}` : u.searchParams.get('code')!);
      caughtCode = null;
    }
  });
  await new Promise<void>((r) => catcher.listen(0, '127.0.0.1', r));
  REDIRECT = `http://127.0.0.1:${(catcher.address() as AddressInfo).port}/cb`;
});

test.afterAll(async () => {
  gate?.kill();
  await new Promise((r) => catcher.close(r));
});

/** One full member connect (identity-first, spec §7.5 pin): the GATE
 *  authenticates the member first (browserid dialog popup on the first
 *  connect; the origin-wide session auto-bounces afterwards), raises the
 *  request pinned to them with their ACTUAL entitlement, and the member
 *  approves the pinned connection card → code lands on the catcher. */
async function connectMember(memberPage: any, request: any, member: any, opts: { expectLogin: boolean; noJs?: boolean }) {
  // No-JS fallback (spec §7.5): with the mediator script unavailable the
  // continue link is a plain navigation → the redirect lane → the broker's
  // consent card, exactly as before the present lane existed.
  if (opts.noJs) await memberPage.route('**/include.js', (r: any) => r.abort());
  const reg = await (
    await request.post(`${GATE}/register`, { data: { redirect_uris: [REDIRECT], client_name: 'Claude' } })
  ).json();
  const p = pkce();
  const codePromise = new Promise<string>((resolve) => { caughtCode = resolve; });
  await memberPage.goto(
    `${GATE}/authorize?client_id=${reg.client_id}&redirect_uri=${encodeURIComponent(REDIRECT)}` +
      `&response_type=code&code_challenge=${p.challenge}&code_challenge_method=S256&state=h1` +
      `&scope=${encodeURIComponent('tool:read_text_file tool:list_directory')}`
  );
  if (opts.expectLogin) {
    // First connect: the gate demands ITS login before any broker request.
    await expect(memberPage.locator('#go')).toBeVisible({ timeout: 10000 });
    const popupPromise = memberPage.context().waitForEvent('page');
    await memberPage.click('#go');
    const popup = await popupPromise;
    await new DialogPage(popup).signInExistingUser(member.email, member.pass);
  }
  // A live gate session is never silent: the interstitial names the signed-in
  // identity and offers the switch; one click continues.
  await expect(memberPage.locator('#continue')).toBeVisible({ timeout: 15000 });
  await expect(memberPage.locator('body')).toContainText(member.email);
  await expect(memberPage.locator('#switch')).toBeVisible();
  // Present lane (spec §7.5, g69e): the continue click files the request
  // and hands its code to the wallet through the request mediator — the
  // dialog popup opens on the gate's own origin, no redirect to the broker.
  if (opts.noJs) {
    await memberPage.click('#continue');
    await expect(memberPage.locator('#list .pvcard')).toContainText('Connect Claude to this site?', { timeout: 15000 });
    await expect(memberPage.locator('#list .pvcard')).toContainText(member.email);
    await memberPage.click('button.approve:enabled', { timeout: 5000 });
    return finishConnect(request, reg, p, codePromise);
  }
  const cardPopupPromise = memberPage.context().waitForEvent('page');
  await memberPage.click('#continue');
  const card = await cardPopupPromise;
  // The dialog has a live session from the login above: pick the identity.
  await card.waitForSelector('#pick-email-screen.active', { timeout: 15000 });
  await card.click('#pick-email-form button[type="submit"]');
  // The PINNED connection card in the wallet: names the connection AND the
  // signed-in identity, and lists only the member's actual entitlement —
  // not the host's requested ceiling.
  await card.waitForSelector('#admission-screen.active', { timeout: 20000 });
  await expect(card.locator('#admission-title')).toContainText('Connect Claude to this site?');
  await expect(card.locator('#admission-lead')).toContainText('127.0.0.1');
  await expect(card.locator('#admission-foot')).toContainText('as reported by the site');
  await expect(card.locator('#admission-lead')).toContainText(member.email);
  await expect(card.locator('#admission-grants')).toContainText('tool:read_text_file');
  await expect(card.locator('#admission-grants')).not.toContainText('tool:list_directory');
  await card.click('#admission-approve');
  // The wallet signs the v2 record and answers the registry; the gate page
  // follows return_url through the gate's return leg to the host redirect
  // (the catcher). The record itself travelled by the gate's poll only.
  return finishConnect(request, reg, p, codePromise);
}

async function finishConnect(request: any, reg: any, p: any, codePromise: Promise<string>) {
  const code = await codePromise;
  expect(code, code).not.toMatch(/^ERROR:/);
  const tok = await (
    await request.post(`${GATE}/token`, {
      data: {
        grant_type: 'authorization_code',
        code,
        client_id: reg.client_id,
        redirect_uri: REDIRECT,
        code_verifier: p.verifier,
      },
    })
  ).json();
  // OAuth 2.1 §4.3.1 (audit 2026-11 W4-11): a public client sends its
  // client_id on refresh; keep it with the tokens.
  return { ...tok, client_id: reg.client_id };
}

const callTool = (request: any, token: string, name: string, args: any) =>
  request.post(`${GATE}/mcp`, {
    headers: { authorization: `Bearer ${token}`, accept: 'application/json, text/event-stream' },
    data: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } },
  });

test('owner shares to a member email; member connects, works under S ∩ S′, both sides can revoke', async ({ browser, request }) => {
  test.setTimeout(180000);
  const owner = await createAccount(request);
  const member = await createAccount(request);

  // Boot the credential-less gate with the owner pinned as policy authority.
  gate = spawn(process.execPath, [join(__dirname, '..', 'fixtures', 'gate-server.mjs'), baseUrl, owner.email], { stdio: ['ignore', 'pipe', 'inherit'] });
  await new Promise<void>((resolve, reject) => {
    let out = '';
    gate.stdout!.on('data', (d) => {
      out += String(d);
      const m = /READY (\d+) (\d+)/.exec(out);
      if (!m) return;
      GATE = `http://127.0.0.1:${m[1]}`;
      ADMIN = `http://127.0.0.1:${m[2]}`;
      resolve();
    });
    gate.on('exit', (c) => reject(new Error(`gate exited ${c}`)));
    setTimeout(() => reject(new Error('gate boot timeout')), 30000);
  });

  const ownerCtx = await browser.newContext();
  const memberCtx = await browser.newContext();
  const ownerPage = await ownerCtx.newPage();
  const memberPage = await memberCtx.newPage();
  await signIn(ownerPage, owner.email, owner.pass);
  // The member's broker session comes from the DIALOG during the first
  // connect (which also deposits their keystore certs) — the realistic
  // cold-start: a person with an account but no live session on this browser.

  // 1. OWNER SHARES: the gate raises the authoring ceremony; the owner signs
  //    the policy record at the broker's consent card.
  const share = await (
    await request.post(`${ADMIN}/share`, { data: { grantee: member.email, scopes: ['tool:read_text_file'] } })
  ).json();
  expect(share.consent_uri).toContain(`${baseUrl}/consent/`);
  await ownerPage.goto(share.consent_uri);
  await expect(ownerPage.locator('#list .pvcard')).toContainText('Sign this access grant?');
  await expect(ownerPage.locator('#list .pvcard')).toContainText(member.email);
  await ownerPage.click('button.approve:enabled', { timeout: 5000 });
  await expect(ownerPage.locator('#list .status.ok')).toContainText('Approved', { timeout: 15000 });
  await expect.poll(async () => JSON.stringify(await (await request.get(`${ADMIN}/share/${share.request_id}`)).json()), { timeout: 15000 }).toContain('"done"');

  // 2. MEMBER CONNECTS and works — scoped to S ∩ S′ (read yes, list no).
  const tokens = await connectMember(memberPage, request, member, { expectLogin: true });
  expect(tokens.access_token, JSON.stringify(tokens)).toBeTruthy();
  expect(tokens.scope).toBe('tool:read_text_file');
  expect(tokens.refresh_token).toMatch(/^mrt_/);
  const ok = await callTool(request, tokens.access_token, 'read_text_file', { path: 'hello.txt' });
  expect(await ok.text()).toContain('shared notes from the vault');
  const denied = await callTool(request, tokens.access_token, 'list_directory', { path: '.' });
  expect(await denied.text()).toContain('ACCESS_DENIED');

  // 3. MEMBER-SIDE REVOCATION: the member kills their own connection at
  //    their account; the live bearer dies fail-closed and refresh mints
  //    nothing — but the policy grant survives, so RECONNECTING works.
  await revokeWarrant(memberPage, (w) => !!w.binding_id && String(w.audience).startsWith(GATE));
  await expect.poll(async () => (await callTool(request, tokens.access_token, 'read_text_file', { path: 'hello.txt' })).status(), { timeout: 15000 }).toBe(401);
  const deadRefresh = await (
    await request.post(`${GATE}/token`, { data: { grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: tokens.client_id } })
  ).json();
  expect(deadRefresh.error, JSON.stringify(deadRefresh)).toBe('invalid_grant');
  const tokens2 = await connectMember(memberPage, request, member, { expectLogin: false, noJs: true });
  expect(tokens2.access_token, JSON.stringify(tokens2)).toBeTruthy();
  const okAgain = await callTool(request, tokens2.access_token, 'read_text_file', { path: 'hello.txt' });
  expect(await okAgain.text()).toContain('shared notes from the vault');

  // 4. OWNER-SIDE REVOCATION: the owner revokes the policy record; the
  //    member's access dies everywhere — live bearer (dual status refs,
  //    fail-closed), refresh (freshness-backed mint), and any new connect.
  await revokeWarrant(ownerPage, (w) => !w.binding_id && String(w.audience).startsWith(GATE));
  await expect.poll(async () => (await callTool(request, tokens2.access_token, 'read_text_file', { path: 'hello.txt' })).status(), { timeout: 15000 }).toBe(401);
  const deadRefresh2 = await (
    await request.post(`${GATE}/token`, { data: { grant_type: 'refresh_token', refresh_token: tokens2.refresh_token, client_id: tokens2.client_id } })
  ).json();
  expect(deadRefresh2.error).toBe('invalid_grant');

  await ownerCtx.close();
  await memberCtx.close();
});
