/**
 * Reset Password E2E Tests
 *
 * Since audit M7 (browserid-ng-dw35) the cold sign-in dialog is
 * enumeration-safe: it shows the same optimistic password screen whether or
 * not an account exists, and one "email me a code" hatch covers new users,
 * password-less accounts, AND forgotten passwords. A reset is therefore the
 * unified sign-in-code flow: choose a new password, confirm with the mailed
 * code — the server resolves create-vs-reset after the mailbox proof.
 */

import { test, expect, generateTestEmail, generateTestPassword } from '../fixtures/test-helpers';

const baseUrl = process.env.BROKER_URL || 'http://localhost:3000';

/** Create a verified, password-backed user via the API. */
async function createUser(request: any, email: string, password: string) {
  const stageResponse = await request.post(`${baseUrl}/wsapi/stage_signin_code`, {
    data: { email, pass: password },
  });
  expect(stageResponse.ok()).toBeTruthy();
  const pendingResponse = await request.get(
    `${baseUrl}/wsapi/test/pending_verification?email=${encodeURIComponent(email)}&type=signin_code`
  );
  const pending = await pendingResponse.json();
  await request.post(`${baseUrl}/wsapi/complete_signin_code`, {
    data: { email, token: pending.code },
  });
}

/** Fetch the pending unified sign-in code for an address. */
async function getSigninCode(request: any, email: string): Promise<string> {
  const response = await request.get(
    `${baseUrl}/wsapi/test/pending_verification?email=${encodeURIComponent(email)}&type=signin_code`
  );
  const pending = await response.json();
  expect(pending.success).toBeTruthy();
  expect(pending.code).toBeDefined();
  return pending.code;
}

test.describe('Reset Password Flow (unified sign-in code)', () => {
  test('"Forgot your password?" leads to the choose-a-password code screen', async ({ dialogPage, request }) => {
    const testEmail = generateTestEmail();
    await createUser(request, testEmail, generateTestPassword());

    // An existing account gets the SAME screens as an unknown address (no
    // enumeration): the code first, then the neutral password screen.
    await dialogPage.goto('http://example.com');
    await dialogPage.enterEmail(testEmail);
    await dialogPage.coldToPassword();
    await expect(dialogPage.forgotPasswordLink).toBeVisible();

    await dialogPage.forgotPasswordLink.click();
    await dialogPage.waitForScreen('create');
    await expect(dialogPage.createPasswordInput).toBeVisible();
    await expect(dialogPage.confirmPasswordInput).toBeVisible();
  });

  test('complete password reset with valid code', async ({ dialogPage, request }) => {
    const testEmail = generateTestEmail();
    const newPassword = 'NewResetPassword789!';
    await createUser(request, testEmail, generateTestPassword());

    // Reset = choose the new password up front, then confirm via code.
    await dialogPage.goto('http://example.com');
    await dialogPage.signUpNewUser(testEmail, newPassword);
    await dialogPage.waitForScreen('verify');

    const code = await getSigninCode(request, testEmail);
    await dialogPage.enterVerificationCode(code);

    // Should show success screen
    await dialogPage.waitForSuccess();
  });

  test('can sign in with new password after reset', async ({ dialogPage, request, context }) => {
    const testEmail = generateTestEmail();
    const newPassword = 'NewResetPassword789!';
    await createUser(request, testEmail, generateTestPassword());

    // Request and complete the reset through the dialog.
    await dialogPage.goto('http://example.com');
    await dialogPage.signUpNewUser(testEmail, newPassword);
    await dialogPage.waitForScreen('verify');
    await dialogPage.enterVerificationCode(await getSigninCode(request, testEmail));
    await dialogPage.waitForSuccess();

    // Logout and sign in with new password
    await dialogPage.page.evaluate(async () => {
      const sc = await fetch('/wsapi/session_context', { credentials: 'include' }).then((r) => r.json());
      await fetch('/wsapi/logout', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ csrf: sc.csrf_token }),
      });
    });

    const newPage = await context.newPage();
    await newPage.goto(`${baseUrl}/dialog/dialog.html?origin=http://example.com`);
    await newPage.waitForSelector('#email-screen.active');

    await newPage.fill('#email', testEmail);
    await newPage.click('#email-form button[type="submit"]');
    const sf = newPage.frameLocator('#signin-frame');
    await sf.locator('html[data-ready] #mcode-form:visible, html[data-ready] #login-form:visible').waitFor();
    if (await sf.locator('#mcode-password').isVisible()) await sf.locator('#mcode-password').click();
    await sf.locator('html[data-ready] #login-form').waitFor();

    await sf.locator('#password').fill(newPassword);
    await sf.locator('#login-btn').click();

    // Should succeed
    await newPage.waitForSelector('#success-screen.active');
    await newPage.close();
  });

  test('invalid code is rejected', async ({ dialogPage, request }) => {
    const testEmail = generateTestEmail();
    await createUser(request, testEmail, generateTestPassword());

    await dialogPage.goto('http://example.com');
    await dialogPage.signUpNewUser(testEmail, 'SomeNewPassword123!');
    await dialogPage.waitForScreen('verify');

    // Enter wrong code
    await dialogPage.enterVerificationCode('000000');

    // Should show error
    await expect(dialogPage.verifyError).toBeVisible();
  });

  test('old password does not work after reset', async ({ dialogPage, request, context }) => {
    const testEmail = generateTestEmail();
    const oldPassword = generateTestPassword();
    const newPassword = 'NewResetPassword789!';
    await createUser(request, testEmail, oldPassword);

    // Complete the reset through the dialog.
    await dialogPage.goto('http://example.com');
    await dialogPage.signUpNewUser(testEmail, newPassword);
    await dialogPage.waitForScreen('verify');
    await dialogPage.enterVerificationCode(await getSigninCode(request, testEmail));
    await dialogPage.waitForSuccess();

    // Logout
    await dialogPage.page.evaluate(async () => {
      const sc = await fetch('/wsapi/session_context', { credentials: 'include' }).then((r) => r.json());
      await fetch('/wsapi/logout', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ csrf: sc.csrf_token }),
      });
    });

    // Try old password - should fail
    const newPage = await context.newPage();
    await newPage.goto(`${baseUrl}/dialog/dialog.html?origin=http://example.com`);
    await newPage.waitForSelector('#email-screen.active');

    await newPage.fill('#email', testEmail);
    await newPage.click('#email-form button[type="submit"]');
    const sf = newPage.frameLocator('#signin-frame');
    await sf.locator('html[data-ready] #mcode-form:visible, html[data-ready] #login-form:visible').waitFor();
    if (await sf.locator('#mcode-password').isVisible()) await sf.locator('#mcode-password').click();
    await sf.locator('html[data-ready] #login-form').waitFor();

    await sf.locator('#password').fill(oldPassword);
    await sf.locator('#login-btn').click();

    // Should show error
    await expect(sf.locator('#login-err')).toBeVisible();
    await expect(sf.locator('#login-err')).toContainText('Invalid credentials');

    await newPage.close();
  });
});
