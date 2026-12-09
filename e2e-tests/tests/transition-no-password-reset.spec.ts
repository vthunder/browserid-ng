/**
 * Regression test for bean gg5s, updated for the M7 consolidation (8gqm).
 *
 * A password-less account (created via a primary IdP / bridge, no password
 * ever set) reached with a SECONDARY email must never dead-end. Originally
 * the bug was a signed-out visitor landing on a set-password screen whose
 * POST could only 401; the fix routed signed-out visitors through a mailed
 * code. Since 8gqm the classic stage_reset lane is retired, so the mailed
 * code IS the unified sign-in-code screen: choose a password up front,
 * confirm with the emailed code (stage/complete_signin_code).
 *
 * Since bean 71vt the dialog has no set-password screen at all: a browser
 * on the account signs in as an enrolled device with no password (covered
 * with a real account in new-user-signup.spec.ts); anyone else proves the
 * mailbox with a mailed code.
 *
 * WHY STUBBED: `transition_no_password` requires a genuine password-less
 * account, which only real primary/bridge ceremonies create (the mock IdP's
 * assertions can't verify). So we drive the REAL dialog and stub only
 * address_info — the routing input under test. Since M7 the server only
 * discloses `state` to an owning session, so the stub also represents that
 * precondition; session_context / list_emails decide which branch runs.
 */

import { test, expect } from '@playwright/test';

const BASE_URL = process.env.BROKER_URL || 'http://localhost:3000';

/**
 * Stub address_info to report a secondary email on a password-less account,
 * i.e. compute_state(false, Secondary, Secondary) == "transition_no_password"
 * (see browserid-broker/src/routes/email.rs). No auth/prov fields, so the
 * dialog treats it as a secondary email (not a primary IdP).
 */
async function stubTransitionNoPassword(page, email: string) {
  await page.route('**/wsapi/address_info*', (route) => {
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        type: 'secondary',
        proof: 'smtp',
        state: 'transition_no_password',
        issuer: 'localhost',
        disabled: false,
        normalizedEmail: email.toLowerCase(),
      }),
    });
  });
}

test.describe('transition_no_password routing (gg5s / 8gqm)', () => {
  test('non-owning visitor is mailed a code, with no password to choose', async ({ page }) => {
    // Secondary email on an unregistered (non-primary) domain.
    const email = `nopass-${Date.now()}@secondary-example.test`;

    await stubTransitionNoPassword(page, email);

    // No session cookie -> session_context (left real) reports unauthenticated,
    // so the session cannot prove control of the address.
    await page.goto(`${BASE_URL}/dialog/dialog.html?origin=http://example.com`);
    await expect(page.locator('#email-screen')).toBeVisible();

    await page.fill('#email', email);
    await page.click('#email-form button[type="submit"]');

    // A mailed code, with no password to choose (bean 71vt).
    await expect(page.frameLocator('#signin-frame').locator('html[data-ready] #mcode-form')).toBeVisible({ timeout: 10000 });

    // The regression guard: no set-password screen exists any more.
    await expect(page.locator('#set-password-screen')).toHaveCount(0);
  });

  test('a browser whose login key is live opens on the account address list, cookie or not, and signs in from it', async ({ page, context, request }) => {
    const email = `keyed-${Date.now()}-${Math.floor(Math.random() * 1e6)}@example.com`;
    const code = async () => (await (await request.get(
      `${BASE_URL}/wsapi/test/pending_verification?email=${encodeURIComponent(email)}&type=mailbox_proof`)).json()).code;
    // First sign-in: a mailed code makes the account and enrols this browser.
    await page.goto(`${BASE_URL}/dialog/dialog.html?origin=http://example.com`);
    await page.waitForSelector('#email-screen.active');
    await page.fill('#email', email);
    await page.click('#email-form button[type="submit"]');
    const frame = page.frameLocator('#signin-frame');
    await expect(frame.locator('html[data-ready] #mcode-form')).toBeVisible({ timeout: 10000 });
    await frame.locator('#mcode').fill(await code());
    await frame.locator('#mcode-btn').click();
    await page.waitForSelector('#success-screen.active', { timeout: 20000 });

    // The issuer's cookie goes (expired, cleared); the login key stays.
    await context.clearCookies();
    await page.goto(`${BASE_URL}/dialog/dialog.html?origin=http://other.example`);
    await page.waitForSelector('#pick-email-screen.active', { timeout: 10000 });
    await expect(page.locator('#pick-email-screen')).toContainText(email);
    // Choosing the address signs in: no code, no password, no sign-in page.
    await page.click('#pick-email-form button[type="submit"]');
    await page.waitForSelector('#success-screen.active, #signin-screen.active, #error-screen.active', { timeout: 20000 });
    await expect(page.locator('#success-screen')).toHaveClass(/active/);
  });
});
