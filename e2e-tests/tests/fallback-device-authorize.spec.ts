/**
 * Fallback-IdP device-authorization page (beans d0xb / 2jfh).
 *
 * The broker's own ceremony page at /device-authorize implements the same
 * fragment/return contract a primary's page does (fallback-idp-api-v1 §3):
 * a wallet opens it with pubkeys in the fragment, the user authenticates
 * first-party (broker password), and the certs come back through the
 * return_url delivery lane. Issuance goes through the /device/issue core —
 * one issuance implementation for every consumer.
 *
 * These tests run the REAL flow: real signup, real password auth, real
 * issuance and delivery. Plus the two guarantees the page must keep: a live
 * session still requires an explicit consent click (bean mxcn — never
 * silent), and a cross-origin return_url is never navigated to (bean 9it0).
 */

import { test, expect, BrowserContext, Page } from '@playwright/test';
import { generateKeyPairSync } from 'crypto';
import { addSecondAddress, twoAddressAccount } from '../fixtures/test-helpers';

const PASSWORD = 'e2e-password-1';

function randB64Key(): string {
  // A REAL typed public key (protocol v2 §2) — the server rejects anything
  // that does not parse as one. ML-DSA here only because it is quick to make;
  // a browser would send an rsa3072-pss-sha256 key.
  const { publicKey } = generateKeyPairSync('ml-dsa-44' as any);
  return 'mldsa44:' + (publicKey.export({ format: 'jwk' }) as any).pub;
}

function pageUrl(baseURL: string, email: string, opts: { returnUrl?: string } = {}): string {
  const params = [
    `email=${encodeURIComponent(email)}`,
    `device_pubkey=${encodeURIComponent(randB64Key())}`,
    `config_pubkey=${encodeURIComponent(randB64Key())}`,
    `return_origin=${encodeURIComponent(baseURL)}`,
    `return_url=${encodeURIComponent(opts.returnUrl ?? `${baseURL}/wallet-return`)}`,
  ];
  return `/device-authorize#${params.join('&')}`;
}

async function createAccount(context: BrowserContext, baseURL: string, email: string) {
  const r1 = await context.request.post(`${baseURL}/wsapi/stage_signin_code`, {
    data: { email, pass: PASSWORD },
  });
  expect(r1.ok()).toBeTruthy();
  const pending = await (
    await context.request.get(
      `${baseURL}/wsapi/test/pending_verification?email=${encodeURIComponent(email)}&type=signin_code`
    )
  ).json();
  expect(pending.code).toBeDefined();
  const r2 = await context.request.post(`${baseURL}/wsapi/complete_signin_code`, {
    data: { email, token: pending.code },
  });
  expect(r2.ok()).toBeTruthy();
}

async function stubReturn(page: Page) {
  await page.route('**/wallet-return', (route) =>
    route.fulfill({ contentType: 'text/html', body: '<html><body>return</body></html>' }));
}

// A cold plain mailbox meets the code screen first (bean zjyw); the
// password is one click away.
async function toPasswordForm(page: Page) {
  await expect(page.locator('html[data-ready] #mcode-form')).toBeVisible();
  await page.click('#mcode-password');
  await expect(page.locator('html[data-ready] #login-form')).toBeVisible();
}

// Opens the page and waits until it has asked for its code. A code read
// earlier can be one an earlier step left pending for the same address, and
// the newest code replaces that one.
async function openCodeFirst(page: Page, baseURL: string, email: string): Promise<void> {
  const staged = page.waitForResponse((r) => r.url().includes('/wsapi/stage_mailbox_code'));
  await page.goto(pageUrl(baseURL, email));
  await staged;
}

async function mailboxCode(context: BrowserContext, baseURL: string, email: string): Promise<string> {
  let code: string | undefined;
  await expect.poll(async () => {
    const r = await context.request.get(
      `${baseURL}/wsapi/test/pending_verification?email=${encodeURIComponent(email)}&type=mailbox_proof`);
    code = (await r.json()).code;
    return !!code;
  }, { timeout: 10000 }).toBeTruthy();
  return code!;
}

function uniqueEmail(tag: string): string {
  return `fb-da-${tag}-${Date.now()}-${Math.floor(Math.random() * 1e6)}@example.com`;
}

test.describe('fallback device-authorize ceremony', () => {
  test('password sign-in issues and delivers certs over return_url', async ({ context, page, baseURL }) => {
    const email = uniqueEmail('cold');
    await createAccount(context, baseURL!, email);
    await context.clearCookies(); // cold wallet hop: no session

    await stubReturn(page);
    await page.goto(pageUrl(baseURL!, email));
    await toPasswordForm(page);
    await expect(page.locator('#subtitle')).toContainText(email);
    await page.fill('#password', PASSWORD);
    await page.click('#login-btn');

    await page.waitForURL((url) => url.pathname === '/wallet-return', { timeout: 15000 });
    const frag = new URL(page.url()).hash;
    expect(frag).toContain('device_cert=');
    expect(frag).toContain('config_cert=');
    expect(frag).not.toContain('device_error');
    // Co-located issuer + registry (fallback-idp-api-v1 §3.3): the password
    // ceremony also earned a registry login token, so the wallet needs no
    // second ceremony.
    expect(frag).toContain('&login=');
  });

  test('a live session needs an explicit click — never silent issuance', async ({ context, page, baseURL }) => {
    const email = uniqueEmail('warm');
    await createAccount(context, baseURL!, email);
    // complete_signin_code leaves no session cookie guarantee — sign in
    // explicitly so the session-skip path is what we exercise.
    const r = await context.request.post(`${baseURL}/wsapi/authenticate_user`, {
      data: { email, pass: PASSWORD },
    });
    expect(r.ok()).toBeTruthy();

    await stubReturn(page);
    await page.goto(pageUrl(baseURL!, email));
    await expect(page.locator('#confirm-form')).toBeVisible();
    // No navigation without the gesture.
    await page.waitForTimeout(1500);
    expect(new URL(page.url()).pathname).toBe('/device-authorize');

    await page.click('#confirm-btn');
    await page.waitForURL((url) => url.pathname === '/wallet-return', { timeout: 15000 });
    expect(new URL(page.url()).hash).toContain('device_cert=');
  });

  test('cancel returns device_error=cancelled', async ({ context, page, baseURL }) => {
    const email = uniqueEmail('cancel');
    await createAccount(context, baseURL!, email);
    await context.clearCookies();

    await stubReturn(page);
    await page.goto(pageUrl(baseURL!, email));
    await toPasswordForm(page);
    await page.click('#login-cancel');
    await page.waitForURL((url) => url.pathname === '/wallet-return', { timeout: 10000 });
    expect(new URL(page.url()).hash).toContain('device_error=cancelled');
  });

  test('refuses an untrusted web return_origin before any sign-in (qze7)', async ({ page, baseURL }) => {
    let evilHit = false;
    await page.route('https://evil.example/**', (route) => {
      evilHit = true;
      return route.fulfill({ contentType: 'text/html', body: '<html></html>' });
    });
    const url = pageUrl(baseURL!, uniqueEmail('evil'), { returnUrl: 'https://evil.example/collect' })
      .replace(`return_origin=${encodeURIComponent(baseURL!)}`, `return_origin=${encodeURIComponent('https://evil.example')}`);
    await page.goto(url);
    await expect(page.locator('#fatal')).toBeVisible();
    await expect(page.locator('#fatal-msg')).toContainText('return_origin_not_allowed');
    await expect(page.locator('html[data-ready] #login-form')).toBeHidden();
    await page.waitForTimeout(1500);
    expect(evilHit).toBe(false);
    expect(new URL(page.url()).pathname).toBe('/device-authorize');
  });

  test('never navigates to a cross-origin return_url', async ({ context, page, baseURL }) => {
    const email = uniqueEmail('evil');
    await createAccount(context, baseURL!, email);
    const r = await context.request.post(`${baseURL}/wsapi/authenticate_user`, {
      data: { email, pass: PASSWORD },
    });
    expect(r.ok()).toBeTruthy();

    let evilHit = false;
    await page.route('https://evil.example/**', (route) => {
      evilHit = true;
      return route.fulfill({ contentType: 'text/html', body: '<html></html>' });
    });
    await page.goto(pageUrl(baseURL!, email, { returnUrl: 'https://evil.example/collect' }));
    await expect(page.locator('#confirm-form')).toBeVisible();
    await page.click('#confirm-btn');
    // With return_url stripped (9it0) and no opener, delivery is a no-op.
    await page.waitForTimeout(2500);
    expect(evilHit).toBe(false);
    expect(new URL(page.url()).pathname).toBe('/device-authorize');
  });

  test('stale verification demands a fresh mailbox code before issuing (uboq)', async ({ context, page, baseURL }) => {
    const email = uniqueEmail('stale');
    await createAccount(context, baseURL!, email);
    const bd = await context.request.post(`${baseURL}/wsapi/test/set_verified_at`, {
      data: { email, days_ago: 120 },
    });
    expect((await bd.json()).success).toBeTruthy();
    const r = await context.request.post(`${baseURL}/wsapi/authenticate_user`, {
      data: { email, pass: PASSWORD },
    });
    expect(r.ok()).toBeTruthy();

    await stubReturn(page);
    await page.goto(pageUrl(baseURL!, email));
    await expect(page.locator('#confirm-form')).toBeVisible();
    await page.click('#confirm-btn');

    // Issuance is refused (verification expired) → the page stages a fresh
    // mailbox code instead of delivering.
    await expect(page.locator('#verify-form')).toBeVisible({ timeout: 10000 });
    const pending = await (
      await context.request.get(
        `${baseURL}/wsapi/test/pending_verification?email=${encodeURIComponent(email)}&type=add_email`
      )
    ).json();
    expect(pending.code).toBeDefined();
    await page.fill('#code', pending.code);
    await page.click('#verify-btn');

    await page.waitForURL((url) => url.pathname === '/wallet-return', { timeout: 15000 });
    expect(new URL(page.url()).hash).toContain('device_cert=');
  });

  test('wrong password shows an error and stays put', async ({ context, page, baseURL }) => {
    const email = uniqueEmail('wrongpw');
    await createAccount(context, baseURL!, email);
    await context.clearCookies();

    await stubReturn(page);
    await page.goto(pageUrl(baseURL!, email));
    await toPasswordForm(page);
    await page.fill('#password', 'not-the-password');
    await page.click('#login-btn');
    await expect(page.locator('#login-err')).not.toHaveText('', { timeout: 10000 });
    expect(new URL(page.url()).pathname).toBe('/device-authorize');
  });
});

// ---------------------------------------------------------------------------
// A plain mailbox proven by a mailed code (bean zjyw): the same steps as the
// sign-in dialog. Nothing is issued until the device is added to the account.
// ---------------------------------------------------------------------------
test.describe('fallback device-authorize: mailed code first', () => {
  async function returned(page: Page) {
    await page.waitForURL((url) => url.pathname === '/wallet-return', { timeout: 15000 });
    return new URL(page.url()).hash;
  }

  test('a never-seen address gets certs and a registry login from the code alone', async ({ context, page, baseURL }) => {
    const email = uniqueEmail('new');
    await stubReturn(page);
    await openCodeFirst(page, baseURL!, email);
    await expect(page.locator('html[data-ready] #mcode-form')).toBeVisible();
    await page.fill('#mcode', await mailboxCode(context, baseURL!, email));
    await page.click('#mcode-btn');
    const frag = await returned(page);
    expect(frag).toContain('device_cert=');
    expect(frag).toContain('&login=');
  });

  test('a one-address account with a password is opened by the code alone', async ({ context, page, baseURL }) => {
    const email = uniqueEmail('solo');
    await createAccount(context, baseURL!, email);
    await context.clearCookies();
    await stubReturn(page);
    await openCodeFirst(page, baseURL!, email);
    await page.fill('#mcode', await mailboxCode(context, baseURL!, email));
    await page.click('#mcode-btn');
    const frag = await returned(page);
    expect(frag).toContain('device_cert=');
    expect(frag).toContain('&login=');
    // The password is still the account's password.
    const r = await context.request.post(`${baseURL}/wsapi/authenticate_user`, { data: { email, pass: PASSWORD } });
    expect(r.ok()).toBeTruthy();
  });

  test('one code of two addresses issues nothing; the password adds the device', async ({ browser, context, page, baseURL }) => {
    const email = uniqueEmail('pw');
    await twoAddressAccount(browser, baseURL!, email, PASSWORD);
    await stubReturn(page);
    await openCodeFirst(page, baseURL!, email);
    await page.fill('#mcode', await mailboxCode(context, baseURL!, email));
    await page.click('#mcode-btn');

    await expect(page.locator('#add')).toBeVisible();
    await expect(page.locator('#add-code')).not.toHaveText('···-···');
    expect(new URL(page.url()).pathname).toBe('/device-authorize');

    await page.click('#add-password');
    await page.fill('#password', PASSWORD);
    await page.click('#login-btn');
    const frag = await returned(page);
    expect(frag).toContain('device_cert=');
    expect(frag).toContain('&login=');
  });

  test('approval from a signed-in browser adds the device', async ({ browser, context, page, baseURL }) => {
    const email = uniqueEmail('approve');
    // Browser A: an enrolled device of the account (signs up in the dialog).
    const { DialogPage } = await import('../pages/dialog');
    const ctxA = await browser.newContext();
    const a = new DialogPage(await ctxA.newPage());
    await a.goto('http://example.com');
    await a.signUpNewUser(email, PASSWORD);
    await a.waitForScreen('verify');
    const signup = await (await ctxA.request.get(
      `${baseURL}/wsapi/test/pending_verification?email=${encodeURIComponent(email)}&type=signin_code`)).json();
    await a.enterVerificationCode(signup.code);
    await a.waitForSuccess();
    // A second address, so one mailed code is short of the rule.
    await addSecondAddress(ctxA.request, baseURL!);

    await stubReturn(page);
    await openCodeFirst(page, baseURL!, email);
    await page.fill('#mcode', await mailboxCode(context, baseURL!, email));
    await page.click('#mcode-btn');
    await expect(page.locator('#add-code')).not.toHaveText('···-···');
    const approvalCode = (await page.locator('#add-code').textContent())!.trim();

    const account = await ctxA.newPage();
    await account.goto(`${baseURL}/account`);
    const form = account.locator('form[data-approval]').first();
    await form.waitFor({ timeout: 20000 });
    await form.locator('input[name=code]').fill(approvalCode);
    await form.locator('button[type=submit]').click();

    const frag = await returned(page);
    expect(frag).toContain('device_cert=');
    expect(frag).toContain('&login=');
    await ctxA.close();
  });

  test('"Not your account?" moves the address to a new account and signs in', async ({ browser, context, page, baseURL }) => {
    const email = uniqueEmail('move');
    await twoAddressAccount(browser, baseURL!, email, PASSWORD);
    await stubReturn(page);
    await openCodeFirst(page, baseURL!, email);
    await page.fill('#mcode', await mailboxCode(context, baseURL!, email));
    await page.click('#mcode-btn');
    await page.click('#add-not-mine');
    await expect(page.locator('#notmine-email')).toHaveText(email);
    await page.click('#notmine-go');
    const frag = await returned(page);
    expect(frag).toContain('device_cert=');
    expect(frag).toContain('&login=');
    // The old password no longer opens the address.
    const r = await context.request.post(`${baseURL}/wsapi/authenticate_user`, { data: { email, pass: PASSWORD } });
    expect(r.ok()).toBeFalsy();
  });

  test('cancel after the code returns device_error=cancelled', async ({ browser, context, page, baseURL }) => {
    const email = uniqueEmail('cancel2');
    await twoAddressAccount(browser, baseURL!, email, PASSWORD);
    await stubReturn(page);
    await openCodeFirst(page, baseURL!, email);
    await page.fill('#mcode', await mailboxCode(context, baseURL!, email));
    await page.click('#mcode-btn');
    await expect(page.locator('#add')).toBeVisible();
    await page.click('#add-cancel');
    expect(await returned(page)).toContain('device_error=cancelled');
  });
});

// ---------------------------------------------------------------------------
// Bridge-verified (E2) identities — bean n5ty. The local broker has no
// Google credentials, so discovery is stubbed to proof=oidc and the claim
// popup is faked; the broker session and the issuance behind the page stay
// REAL (the account is password-backed, so the mint allows once the page
// believes the bridge hop succeeded).
test.describe('fallback device-authorize: bridge-verified identities', () => {
  async function stubOidcDiscovery(page: Page, baseURL: string, email: string) {
    await page.context().route('**/wsapi/address_info**', (route) =>
      route.fulfill({
        contentType: 'application/json',
        body: JSON.stringify({
          type: 'secondary', issuer: 'localhost:3000', disabled: false,
          normalizedEmail: email, proof: 'oidc', claim: `${baseURL}/oidc/claim`,
        }),
      }));
  }

  function fakeClaimPopup(page: Page, result: Record<string, unknown>) {
    // The popup stands in for the broker's post-OAuth resume page: it
    // broadcasts the claim result on the dialog's same-origin channel.
    return page.context().route('**/oidc/claim**', (route) =>
      route.fulfill({
        contentType: 'text/html',
        body: `<html><body><script>
          const chan = new BroadcastChannel('browserid:oidc_claim_resume');
          let n = 0;
          const t = setInterval(() => {
            chan.postMessage(Object.assign({ type: 'browserid:oidc_claim_result',
              nonce: 'test-' + n }, ${JSON.stringify(result)}));
            if (++n > 10) clearInterval(t);
          }, 200);
        </script></body></html>`,
      }));
  }

  test('routes a bridge-verified identity to the bridge screen, never the password form', async ({ context, page, baseURL }) => {
    const email = uniqueEmail('bridge-route');
    await createAccount(context, baseURL!, email);
    await context.clearCookies();
    await stubOidcDiscovery(page, baseURL!, email);

    await stubReturn(page);
    await page.goto(pageUrl(baseURL!, email));
    await expect(page.locator('#bridge-form')).toBeVisible();
    await expect(page.locator('#bridge-btn')).toContainText('Continue with Google');
    await expect(page.locator('html[data-ready] #login-form')).toBeHidden();
    // No issuance without the gesture.
    await page.waitForTimeout(1200);
    expect(new URL(page.url()).pathname).toBe('/device-authorize');

    await page.click('#bridge-cancel');
    await page.waitForURL((url) => url.pathname === '/wallet-return', { timeout: 10000 });
    expect(new URL(page.url()).hash).toContain('device_error=cancelled');
  });

  test('bridge hop → issuance → delivery (claim simulated, session + mint real)', async ({ context, page, baseURL }) => {
    const email = uniqueEmail('bridge-ok');
    await createAccount(context, baseURL!, email);
    const r = await context.request.post(`${baseURL}/wsapi/authenticate_user`, {
      data: { email, pass: PASSWORD },
    });
    expect(r.ok()).toBeTruthy();
    await stubOidcDiscovery(page, baseURL!, email);
    await fakeClaimPopup(page, { ok: true, email });

    await stubReturn(page);
    await page.goto(pageUrl(baseURL!, email));
    await expect(page.locator('#bridge-form')).toBeVisible();
    await page.click('#bridge-btn');

    await page.waitForURL((url) => url.pathname === '/wallet-return', { timeout: 15000 });
    const frag = new URL(page.url()).hash;
    expect(frag).toContain('device_cert=');
    expect(frag).toContain('config_cert=');
  });

  test('claim refused with password-required runs the attach leg: password, then the bridge again', async ({ context, page, baseURL }) => {
    const email = uniqueEmail('bridge-pw');
    await createAccount(context, baseURL!, email);
    await context.clearCookies();
    await stubOidcDiscovery(page, baseURL!, email);
    await fakeClaimPopup(page, { ok: false, email, reason: 'password required' });

    await stubReturn(page);
    await page.goto(pageUrl(baseURL!, email));
    await expect(page.locator('#bridge-form')).toBeVisible();
    await page.click('#bridge-btn');

    // kts0: the page collects the password, then offers the bridge again.
    await expect(page.locator('html[data-ready] #login-form')).toBeVisible({ timeout: 10000 });
    await expect(page.locator('#login-err')).toContainText('Confirm your password');
    await page.fill('#password', PASSWORD);
    await page.click('#login-btn');
    await expect(page.locator('#bridge-form')).toBeVisible({ timeout: 10000 });
  });
});

// Embedded by this origin's own web wallet, the login dialog (bean wmcl):
// the page may be framed by its own origin and by nothing else, answers the
// embedding window by postMessage, and binds the holder the wallet names.
test.describe('fallback device-authorize: embedded by the dialog', () => {
  const holderOf = (cert: string) =>
    JSON.parse(Buffer.from(cert.split('.')[1], 'base64url').toString()).holder as string;

  // A same-origin host standing in for the dialog: it frames the page and
  // records the one message the frame posts.
  async function embed(page: Page, baseURL: string, email: string, holder?: string) {
    await page.route('**/wallet-host', (route) =>
      route.fulfill({ contentType: 'text/html', body: '<html><body><iframe id="f" style="width:460px;height:640px"></iframe></body></html>' }));
    await page.goto(`${baseURL}/wallet-host`);
    const src = pageUrl(baseURL, email).replace(/&return_url=[^&]*/, '')
      + (holder ? `&holder=${encodeURIComponent(holder)}` : '');
    await page.evaluate((src) => {
      const f = document.getElementById('f') as HTMLIFrameElement;
      (window as any).answer = new Promise((resolve) => {
        window.addEventListener('message', (e) => {
          if (e.origin === location.origin && e.source === f.contentWindow) resolve(e.data);
        });
      });
      f.src = src;
    }, src);
    return page.frameLocator('#f');
  }

  test('is framed by its own origin only', async ({ request, baseURL }) => {
    const r = await request.get(`${baseURL}/device-authorize`);
    expect(r.headers()['content-security-policy']).toContain("frame-ancestors 'self'");
    expect(r.headers()['x-frame-options']).toBe('SAMEORIGIN');
  });

  test('answers the embedding window, and the frame stays put', async ({ context, page, baseURL }) => {
    const email = `embed-${Date.now()}@example.com`;
    const frame = await embed(page, baseURL!, email);
    await expect(frame.locator('html[data-ready] #mcode-form')).toBeVisible();
    await frame.locator('#mcode').fill(await mailboxCode(context, baseURL!, email));
    await frame.locator('#mcode-btn').click();
    const msg: any = await page.evaluate(() => (window as any).answer);
    expect(msg.type).toBe('browserid:device_certs');
    expect(msg.login).toBeTruthy();
    expect(holderOf(msg.config_cert)).toBe(holderOf(msg.device_cert));
    expect(new URL(page.url()).pathname).toBe('/wallet-host');
  });

  test('binds the holder the wallet names, when it is the account\'s', async ({ context, page, baseURL }) => {
    const email = `embed-holder-${Date.now()}@example.com`;
    await createAccount(context, baseURL!, email);
    // The password once; after that the live session is enough.
    let signedIn = false;
    const issue = async (holder?: string) => {
      const frame = await embed(page, baseURL!, email, holder);
      // Signed in, the embedded page issues at once: choosing the address
      // in the wallet was the gesture.
      if (!signedIn) {
        await frame.locator('#mcode-password').click();
        await frame.locator('#password').fill(PASSWORD);
        await frame.locator('#login-btn').click();
        signedIn = true;
      }
      const msg: any = await page.evaluate(() => (window as any).answer);
      expect(msg.type, JSON.stringify(msg)).toBe('browserid:device_certs');
      return holderOf(msg.device_cert);
    };
    const holder = await issue();
    expect(await issue(holder)).toBe(holder);
    // Not this account's: a fresh one in its place, not a refusal.
    const other = await issue('zzzz.not-mine');
    expect(other).not.toBe('zzzz.not-mine');
    expect(other).not.toBe(holder);
  });

  test('cancel answers the embedding window with an error', async ({ page, baseURL }) => {
    const frame = await embed(page, baseURL!, `embed-cancel-${Date.now()}@example.com`);
    await expect(frame.locator('html[data-ready] #mcode-form')).toBeVisible();
    await frame.locator('#mcode-cancel').click();
    const msg: any = await page.evaluate(() => (window as any).answer);
    expect(msg.type).toBe('browserid:device_error');
    expect(msg.reason).toBe('cancelled');
  });
});
