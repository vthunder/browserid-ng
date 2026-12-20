/**
 * /account as its own device (registry-api-v1 §2, §4.2): a password sign-in
 * logs the page in to the registry with this browser's login key; the
 * roster's "You, on your devices" draws one row per login key (labelled from
 * the User-Agent), this browser marked and shown even with no certs; a
 * reload is headless (stored_key); renaming goes through login-keys/rename;
 * without a key the page signs out rather than fall back to the cookie.
 */
import { test, expect } from '@playwright/test';
import { accountPasswordSignIn } from '../fixtures/test-helpers';

const baseUrl = process.env.BROKER_URL || 'http://localhost:3000';

async function createAccount(request: any) {
  const email = `acct-${Date.now()}-${Math.floor(Math.random() * 1e6)}@example.test`;
  const pass = 'Password123!';
  await request.post(`${baseUrl}/wsapi/stage_signin_code`, { data: { email, pass } });
  const pending = await (
    await request.get(`${baseUrl}/wsapi/test/pending_verification?email=${encodeURIComponent(email)}&type=signin_code`)
  ).json();
  await request.post(`${baseUrl}/wsapi/complete_signin_code`, { data: { email, token: pending.code } });
  return { email, pass };
}

async function signIn(page: any, email: string, pass: string) {
  await accountPasswordSignIn(page, email, pass);
  await expect(page.locator('#app')).toBeVisible({ timeout: 10000 });
}

test('the roster lists this browser by its login key and the page signs out without one', async ({ page, request }) => {
  const { email, pass } = await createAccount(request);
  await page.goto(`${baseUrl}/account`);
  await signIn(page, email, pass);

  // One device row: this browser's login key, named from the User-Agent,
  // holding the certs the dialog's sign-in got for it (bean wmcl: the
  // account page signs in through the dialog, as any site does).
  const sections = page.locator('#sections');
  await expect(sections).toContainText('this device', { timeout: 10000 });
  await expect(sections).toContainText('Chrome');
  await expect(sections).toContainText('Full control of ' + email);
  await expect(page.locator('#sections .arow')).toHaveCount(1);
  // The old card is gone.
  await expect(page.locator('#lk-list')).toHaveCount(0);

  // The registry agrees: one live login key, the current one, and the
  // address's two certs.
  const state = await page.evaluate(async () => {
    const R = (window as any).Registry;
    const keys = (await R.call('GET', '/api/v1/login-keys')).login_keys.filter((k: any) => !k.revoked);
    const certs = (await R.call('GET', '/api/v1/certs')).certs;
    return { keys: keys.map((k: any) => k.current), certs: certs.length };
  });
  expect(state).toEqual({ keys: [true], certs: 2 });

  // A reload is headless: stored_key, still one row.
  await page.reload();
  await expect(page.locator('#app')).toBeVisible({ timeout: 10000 });
  await expect(sections).toContainText('this device', { timeout: 10000 });

  // Rename it from the detail view (login-keys/rename).
  await page.locator('#sections .rowtoggle').first().click();
  await page.locator('#sections .managelink').first().click();
  await expect(page.locator('#detail-card')).toBeVisible();
  await page.click('#rn-edit');
  await page.fill('#rn-input', 'My test browser');
  await page.click('#rn-save');
  await expect(page.locator('#detail-card')).toContainText('My test browser', { timeout: 10000 });
  await page.click('#detail-back');
  await expect(sections).toContainText('My test browser', { timeout: 10000 });

  // Without a login key the page does not fall back to the cookie: it
  // signs out, and the sign-in card says why.
  await page.evaluate(async () => {
    const R = (window as any).Registry;
    await R.call('POST', '/api/v1/login-keys/revoke', { kid: R.loginKid() });
    await R.forgetLoginKey();
  });
  await page.reload();
  await expect(page.locator('#signin')).toBeVisible({ timeout: 10000 });
  await expect(page.locator('#si-lead')).toContainText('sign in again');

  // Signing in again enrols a fresh key: one row again, fresh name.
  await signIn(page, email, pass);
  await expect(sections).toContainText('this device', { timeout: 10000 });
  await expect(page.locator('#sections .arow')).toHaveCount(1);
  await expect(sections).not.toContainText('My test browser');
});


/**
 * Bean swza: a sign-in with an address another issuer proves (a primary)
 * enrols this browser's login key and opens no cookie session on the way,
 * so the page came back to its own sign-in form, every time. The state is
 * the same as here, where the cookie is dropped after a sign-in: a live
 * login key and no cookie session. The page is then signed in on the key's
 * word, and an explicit sign-out (which revokes the key) still signs out.
 */
test('a browser whose login key is live opens the account page with no cookie session', async ({ page, context, request }) => {
  const { email, pass } = await createAccount(request);
  await page.goto(`${baseUrl}/account`);
  await signIn(page, email, pass);
  await expect(page.locator('#sections')).toContainText('this device', { timeout: 10000 });

  await context.clearCookies();
  expect((await (await page.request.get(`${baseUrl}/wsapi/session_context`)).json()).authenticated).toBe(false);
  await page.reload();
  await expect(page.locator('#app')).toBeVisible({ timeout: 10000 });
  await expect(page.locator('#signin')).toBeHidden();
  await expect(page.locator('#sections')).toContainText('Full control of ' + email, { timeout: 10000 });
  const ctx = await (await page.request.get(`${baseUrl}/wsapi/session_context`)).json();
  expect(ctx.authenticated).toBe(true);
  expect(ctx.admitted).toBe(true);

  // Signing out revokes the key: the next visit is signed out, cookie or not.
  await page.click('#signout');
  await expect(page.locator('#signin')).toBeVisible({ timeout: 10000 });
  await page.reload();
  await expect(page.locator('#signin')).toBeVisible({ timeout: 10000 });
  await expect(page.locator('#app')).toBeHidden();
});


/**
 * Bean svs7: the policy editor under Account settings reads the account's
 * effective rule and saves within the floors; a device row says how it got
 * in (this browser: with the password).
 */
test('the policy editor saves within the floors and rows say how they got in', async ({ page, request }) => {
  const { email, pass } = await createAccount(request);
  await page.goto(`${baseUrl}/account`);
  await signIn(page, email, pass);
  await expect(page.locator('#sections')).toContainText('this device', { timeout: 10000 });
  // The row's detail names the method.
  await page.locator('#sections .rowtoggle').first().click();
  await page.locator('#sections .managelink').first().click();
  await expect(page.locator('#detail-card')).toContainText('added with your password', { timeout: 10000 });
  await page.click('#detail-back');

  await page.click('#set-policy');
  await expect(page.locator('#policy-form')).toBeVisible();
  // A single-identity account: only "any one address" is offered.
  await expect(page.locator('#pol-proofs option')).toHaveCount(1);
  await expect(page.locator('#pol-approval')).toBeChecked();
  await page.locator('#pol-approval').uncheck();
  await page.click('#pol-go');
  await expect(page.locator('#pol-status')).toHaveText('Saved.', { timeout: 10000 });
  const stored = await page.evaluate(async () => (await (window as any).Registry.call('GET', '/api/v1/account/policy')).policy);
  expect(stored.approval).toBe(false);
  expect(stored.proofs).toBe(1);
});
