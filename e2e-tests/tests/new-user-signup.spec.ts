/**
 * New User Signup E2E Tests
 *
 * Ported from browserid/automation-tests/tests/new-user/new-user-secondary-test.js
 *
 * Tests the new user registration flow through the dialog.
 * Unlike the original which used restmail, we use our test endpoint
 * to retrieve verification codes.
 */

import { test, expect, generateTestEmail, generateTestPassword } from '../fixtures/test-helpers';

test.describe('New User Signup Flow', () => {
  test('a new email gets a code first, with the password one link away', async ({ dialogPage }) => {
    const newEmail = generateTestEmail();
    await dialogPage.goto('http://example.com');

    // The dialog does not say whether the address has an account: it mails
    // a code either way (bean zjyw).
    await dialogPage.enterEmail(newEmail);
    await dialogPage.waitForScreen('verify');
    await expect(dialogPage.page.locator('#verify-lead-mailbox')).toBeVisible();
    await expect(dialogPage.page.locator('#verify-password-link')).toHaveText('I have a password');

    // "I have a password": the neutral password screen, not "Welcome back".
    await dialogPage.page.click('#verify-password-link');
    await dialogPage.waitForScreen('password');
    await expect(dialogPage.page.locator('#password-heading')).toHaveText('Enter your password');
    await expect(dialogPage.emailCodeLink).toBeVisible();

    // "Forgot your password?" leads to the choose-a-password code screen.
    await dialogPage.page.click('#forgot-password-link');
    await dialogPage.waitForScreen('create');
    await expect(dialogPage.createPasswordInput).toBeVisible();
    await expect(dialogPage.confirmPasswordInput).toBeVisible();
  });

  test('a never-seen address signs in with the mailed code alone', async ({ dialogPage, request }) => {
    const newEmail = generateTestEmail();
    const baseUrl = process.env.BROKER_URL || 'http://localhost:3000';
    await dialogPage.goto('http://example.com');

    await dialogPage.enterEmail(newEmail);
    await dialogPage.waitForScreen('verify');
    const pending = await (await request.get(
      `${baseUrl}/wsapi/test/pending_verification?email=${encodeURIComponent(newEmail)}&type=mailbox_proof`
    )).json();
    expect(pending.code).toBeDefined();
    await dialogPage.enterVerificationCode(pending.code);

    // No password was asked for or chosen.
    await dialogPage.waitForSuccess();
  });

  test('an account made with a code signs in again here without choosing a password', async ({ dialogPage, request }) => {
    const email = generateTestEmail();
    const baseUrl = process.env.BROKER_URL || 'http://localhost:3000';
    const page = dialogPage.page;
    await dialogPage.goto('http://example.com');
    await dialogPage.enterEmail(email);
    await dialogPage.waitForScreen('verify');
    const pending = await (await request.get(
      `${baseUrl}/wsapi/test/pending_verification?email=${encodeURIComponent(email)}&type=mailbox_proof`
    )).json();
    await dialogPage.enterVerificationCode(pending.code);
    await dialogPage.waitForSuccess();

    // The same browser, a second request (another site, or an approval):
    // it is already a device of the account (bean eepj).
    await page.goto(`/dialog/dialog.html?origin=${encodeURIComponent('http://other.example.com')}`);
    await page.waitForSelector('#email-screen.active, #pick-email-screen.active', { timeout: 10000 });
    if (await page.locator('#pick-email-screen.active').count()) {
      await page.click('#pick-email-form button[type="submit"]');
    } else {
      await dialogPage.enterEmail(email);
    }
    await page.waitForSelector('#success-screen.active, #password-screen.active, #create-screen.active, #verify-screen.active, #error-screen.active', { timeout: 15000 });
    await expect(page.locator('#success-screen')).toHaveClass(/active/);
  });

  test('an account with no password adds a second address and signs in with it, still with no password', async ({ dialogPage, request }) => {
    const first = generateTestEmail();
    const second = generateTestEmail();
    const baseUrl = process.env.BROKER_URL || 'http://localhost:3000';
    const page = dialogPage.page;
    const code = async (email: string, type: string) => (await (await request.get(
      `${baseUrl}/wsapi/test/pending_verification?email=${encodeURIComponent(email)}&type=${type}`
    )).json()).code;
    await dialogPage.goto('http://example.com');
    await dialogPage.enterEmail(first);
    await dialogPage.waitForScreen('verify');
    await dialogPage.enterVerificationCode(await code(first, 'mailbox_proof'));
    await dialogPage.waitForSuccess();

    // Same browser, now on the account: add another mailbox address.
    await page.goto(`/dialog/dialog.html?origin=${encodeURIComponent('http://example.com')}`);
    await page.waitForSelector('#pick-email-screen.active', { timeout: 10000 });
    await page.click('#add-email-link');
    await page.waitForSelector('#add-email-screen.active');
    await page.fill('#new-email', second);
    await page.click('#add-email-form button[type="submit"]');
    await page.waitForSelector('#add-email-verify-screen.active', { timeout: 10000 });
    await page.fill('#add-email-code', await code(second, 'add_email'));
    await page.click('#add-email-verify-form button[type="submit"]');

    // Signed in as the new address; no password screen of any kind (71vt).
    await page.waitForSelector('#success-screen.active, #password-screen.active, #create-screen.active, #error-screen.active, #verify-screen.active', { timeout: 20000 });
    await expect(page.locator('#success-screen')).toHaveClass(/active/);
    await expect(page.locator('#set-password-screen')).toHaveCount(0);
  });

  test('a mailed code alone does not open an account that has a password', async ({ dialogPage, request }) => {
    const email = generateTestEmail();
    const password = generateTestPassword();
    const baseUrl = process.env.BROKER_URL || 'http://localhost:3000';
    const code = async (type: string) => (await (await request.get(
      `${baseUrl}/wsapi/test/pending_verification?email=${encodeURIComponent(email)}&type=${type}`
    )).json()).code;
    // An account with a password, made through the API.
    await request.post(`${baseUrl}/wsapi/stage_signin_code`, { data: { email, pass: password } });
    await request.post(`${baseUrl}/wsapi/complete_signin_code`, { data: { email, token: await code('signin_code') } });

    await dialogPage.goto('http://example.com');
    await dialogPage.enterEmail(email);
    await dialogPage.waitForScreen('verify');
    await dialogPage.enterVerificationCode(await code('mailbox_proof'));

    // Nothing is issued: the same add-this-browser step as any sign-in,
    // with a code to approve from another device and "Not your account?".
    await dialogPage.page.waitForSelector('#enrol-screen.active');
    await expect(dialogPage.page.locator('#enrol-code')).not.toHaveText('···-···');
    await expect(dialogPage.page.locator('#enrol-not-mine')).toBeVisible();

    // The password is the other way in, and finishes the sign-in.
    await dialogPage.page.click('#enrol-other');
    await dialogPage.page.fill('#enrol-password', password);
    await dialogPage.page.click('#enrol-password-form button[type="submit"]');
    await dialogPage.waitForSuccess();
  });

  test('a forgotten password is reset from the code just entered, with no second mail', async ({ dialogPage, request }) => {
    const email = generateTestEmail();
    const baseUrl = process.env.BROKER_URL || 'http://localhost:3000';
    const code = async (type: string) => (await (await request.get(
      `${baseUrl}/wsapi/test/pending_verification?email=${encodeURIComponent(email)}&type=${type}`
    )).json()).code;
    await request.post(`${baseUrl}/wsapi/stage_signin_code`, { data: { email, pass: generateTestPassword() } });
    await request.post(`${baseUrl}/wsapi/complete_signin_code`, { data: { email, token: await code('signin_code') } });

    await dialogPage.goto('http://example.com');
    await dialogPage.enterEmail(email);
    await dialogPage.waitForScreen('verify');
    await dialogPage.enterVerificationCode(await code('mailbox_proof'));
    await dialogPage.page.waitForSelector('#enrol-screen.active');

    // Behind "Other ways": the password, and a reset that asks only for the
    // new password (the mailbox is already proven).
    await dialogPage.page.click('#enrol-other');
    await dialogPage.page.click('#enrol-forgot');
    await dialogPage.waitForScreen('create');
    await expect(dialogPage.page.locator('#create-title')).toHaveText('Choose a new password');
    const fresh = generateTestPassword();
    await dialogPage.page.fill('#create-password', fresh);
    await dialogPage.page.fill('#confirm-password', fresh);
    await dialogPage.page.click('#create-submit');
    await dialogPage.waitForSuccess();

    // The new password is the account's password now.
    const r = await request.post(`${baseUrl}/wsapi/authenticate_user`, { data: { email, pass: fresh } });
    expect(r.status()).toBe(200);
  });

  test('a mailed code plus approval from a signed-in browser adds the new browser', async ({ browser, request }) => {
    const { DialogPage } = await import('../pages/dialog');
    const email = generateTestEmail();
    const password = generateTestPassword();
    const baseUrl = process.env.BROKER_URL || 'http://localhost:3000';
    const code = async (type: string) => (await (await request.get(
      `${baseUrl}/wsapi/test/pending_verification?email=${encodeURIComponent(email)}&type=${type}`
    )).json()).code;

    // Browser A: signs up with a password through the dialog, so it is an
    // enrolled device of the account.
    const ctxA = await browser.newContext();
    const a = new DialogPage(await ctxA.newPage());
    await a.goto('http://example.com');
    await a.signUpNewUser(email, password);
    await a.waitForScreen('verify');
    await a.enterVerificationCode(await code('signin_code'));
    await a.waitForSuccess();

    // Browser B: a new browser proves the mailbox by code. The account has
    // a password, so nothing is issued and the approval code shows.
    const ctxB = await browser.newContext();
    const b = new DialogPage(await ctxB.newPage());
    await b.goto('http://example.com');
    await b.enterEmail(email);
    await b.waitForScreen('verify');
    await b.enterVerificationCode(await code('mailbox_proof'));
    await b.page.waitForSelector('#enrol-screen.active');
    await expect(b.page.locator('#enrol-code')).not.toHaveText('···-···');
    const approvalCode = (await b.page.locator('#enrol-code').textContent())!.trim();

    // Browser A approves it on the account page.
    const account = await ctxA.newPage();
    await account.goto(`${baseUrl}/account`);
    const form = account.locator('form[data-approval]').first();
    await form.waitFor({ timeout: 20000 });
    await form.locator('input[name=code]').fill(approvalCode);
    await form.locator('button[type=submit]').click();

    // Browser B finishes signing in without ever typing the password.
    await b.waitForSuccess();
    await ctxA.close();
    await ctxB.close();
  });

  test('password mismatch shows error', async ({ dialogPage }) => {
    const newEmail = generateTestEmail();
    await dialogPage.goto('http://example.com');

    // Reach the sign-in-code screen via the hatch
    await dialogPage.openSigninCodeScreen(newEmail);

    // Enter mismatched passwords
    await dialogPage.createPasswordInput.fill('Password123!');
    await dialogPage.confirmPasswordInput.fill('DifferentPassword!');
    await dialogPage.createAccountButton.click();

    // Should show error
    const confirmError = dialogPage.page.locator('#confirm-password-error');
    await expect(confirmError).toBeVisible();
    await expect(confirmError).toHaveText('Passwords do not match');
  });

  test('short password is rejected by HTML5 validation', async ({ dialogPage }) => {
    const newEmail = generateTestEmail();
    await dialogPage.goto('http://example.com');

    // Reach the sign-in-code screen via the hatch
    await dialogPage.openSigninCodeScreen(newEmail);

    // Enter short password
    await dialogPage.createPasswordInput.fill('short');
    await dialogPage.confirmPasswordInput.fill('short');

    // Try to submit - HTML5 validation should prevent it
    await dialogPage.createAccountButton.click();

    // We should still be on the create screen (form didn't submit)
    // because HTML5 minlength validation blocks it
    await expect(dialogPage.createScreen).toHaveClass(/active/);

    // The password input should have the :invalid pseudo-class
    // We can check by verifying the create screen is still active
    await expect(dialogPage.createPasswordInput).toBeVisible();
  });

  test('successful signup leads to verification screen', async ({ dialogPage }) => {
    const newEmail = generateTestEmail();
    const password = generateTestPassword();

    await dialogPage.goto('http://example.com');

    // Sign up
    await dialogPage.signUpNewUser(newEmail, password);

    // Should show verification screen
    await dialogPage.waitForScreen('verify');
    await expect(dialogPage.verificationCodeInput).toBeVisible();
  });

  test('complete signup with verification code', async ({ dialogPage, request }) => {
    const newEmail = generateTestEmail();
    const password = generateTestPassword();
    const baseUrl = process.env.BROKER_URL || 'http://localhost:3000';

    await dialogPage.goto('http://example.com');

    // Sign up
    await dialogPage.signUpNewUser(newEmail, password);
    await dialogPage.waitForScreen('verify');

    // Get verification code from test endpoint
    const pendingResponse = await request.get(
      `${baseUrl}/wsapi/test/pending_verification?email=${encodeURIComponent(newEmail)}&type=signin_code`
    );
    const pending = await pendingResponse.json();
    expect(pending.success).toBeTruthy();
    expect(pending.code).toBeDefined();

    // Enter verification code
    await dialogPage.enterVerificationCode(pending.code);

    // Should show success screen
    await dialogPage.waitForSuccess();
    await expect(dialogPage.successScreen).toHaveClass(/active/);
  });

  test('invalid verification code shows error', async ({ dialogPage }) => {
    const newEmail = generateTestEmail();
    const password = generateTestPassword();

    await dialogPage.goto('http://example.com');

    // Sign up
    await dialogPage.signUpNewUser(newEmail, password);
    await dialogPage.waitForScreen('verify');

    // Enter wrong verification code
    await dialogPage.enterVerificationCode('000000');

    // Should show error
    await expect(dialogPage.verifyError).toBeVisible();
  });

  test('back button from create screen returns to email screen', async ({ dialogPage }) => {
    const newEmail = generateTestEmail();
    await dialogPage.goto('http://example.com');

    // Reach the sign-in-code screen via the hatch
    await dialogPage.openSigninCodeScreen(newEmail);

    // Click back
    await dialogPage.backButton.first().click();

    // Should return to email screen
    await dialogPage.waitForScreen('email');
    await expect(dialogPage.emailInput).toBeVisible();
  });

  test('back button from verify screen returns to email screen', async ({ dialogPage }) => {
    const newEmail = generateTestEmail();
    const password = generateTestPassword();

    await dialogPage.goto('http://example.com');

    // Sign up
    await dialogPage.signUpNewUser(newEmail, password);
    await dialogPage.waitForScreen('verify');

    // Click back
    await dialogPage.backButton.first().click();

    // Should return to email screen
    await dialogPage.waitForScreen('email');
    await expect(dialogPage.emailInput).toBeVisible();
  });
});
