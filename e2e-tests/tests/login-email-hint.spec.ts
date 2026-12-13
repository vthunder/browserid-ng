/**
 * A site asks for one address: `navigator.id.request("login", { email })`.
 * The dialog skips the email screen and goes straight to signing in as that
 * address, and the presentation it returns is for it.
 */
import { test, expect, generateTestPassword } from '../fixtures/test-helpers';
import { DialogPage } from '../pages/dialog';

const BROKER = process.env.BROKER_URL || 'http://localhost:3000';

test('login with an email hint skips the email screen and signs in as that address', async ({ page, request }) => {
  test.setTimeout(90000);
  const email = `hint-${Date.now()}-${Math.random().toString(36).slice(2, 8)}@example.com`;
  const password = generateTestPassword();
  const stage = await request.post(`${BROKER}/wsapi/stage_signin_code`, { data: { email, pass: password } });
  expect(stage.ok()).toBeTruthy();
  const pending = await request
    .get(`${BROKER}/wsapi/test/pending_verification?email=${encodeURIComponent(email)}&type=signin_code`)
    .then(r => r.json());
  expect((await request.post(`${BROKER}/wsapi/complete_signin_code`, { data: { email, token: pending.code } })).ok()).toBeTruthy();

  await page.goto('/');
  await page.addScriptTag({ url: `${BROKER}/include.js` });
  await page.waitForFunction(() => typeof (navigator as any).id?.request === 'function');

  const popupP = page.context().waitForEvent('page');
  await page.evaluate((e) => {
    const w = window as any;
    w.__login = { pending: true };
    (navigator as any).id.request('login', { email: e.toUpperCase() }).then(
      (r: any) => { w.__login = { ok: r }; },
      (err: any) => { w.__login = { err }; });
  }, email);
  const popup = await popupP;
  const dialog = new DialogPage(popup);

  // Straight past the email screen, to signing in as the hinted address.
  await dialog.coldToPassword();
  await expect(popup.locator('#email-screen.active')).toHaveCount(0);
  await dialog.passwordInput.fill(password);
  await dialog.signInButton.click();

  await page.waitForFunction(() => !(window as any).__login.pending, null, { timeout: 30000 });
  const out = await page.evaluate(() => (window as any).__login);
  expect(out.ok, JSON.stringify(out)).toBeTruthy();
  expect(out.ok.email).toBe(email);
  expect(out.ok.presentation).toBeTruthy();
});
