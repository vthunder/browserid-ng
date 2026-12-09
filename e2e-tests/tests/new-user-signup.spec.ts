/**
 * New User Signup E2E Tests
 *
 * Ported from browserid/automation-tests/tests/new-user/new-user-secondary-test.js
 *
 * Tests the new user registration flow through the dialog.
 * Unlike the original which used restmail, we use our test endpoint
 * to retrieve verification codes.
 */

import { test, expect, generateTestEmail, generateTestPassword, addSecondAddress, twoAddressAccount } from '../fixtures/test-helpers';

test.describe('New User Signup Flow', () => {
  test('a new email gets a code first, with the password one link away', async ({ dialogPage }) => {
    const newEmail = generateTestEmail();
    await dialogPage.goto('http://example.com');

    // The dialog does not say whether the address has an account: it mails
    // a code either way (bean zjyw).
    await dialogPage.enterEmail(newEmail);
    await dialogPage.waitForScreen('verify');
    await expect(dialogPage.signin.locator('html[data-ready] #mcode-form')).toBeVisible();
    await expect(dialogPage.signin.locator('#mcode-password')).toHaveText('I have a password');

    // "I have a password": a neutral password step, the same for everyone.
    await dialogPage.signin.locator('#mcode-password').click();
    await dialogPage.waitForScreen('password');
    await expect(dialogPage.signin.locator('#title')).toHaveText('Sign in');
    await expect(dialogPage.emailCodeLink).toBeVisible();

    // "Forgot your password?" leads to the choose-a-password code screen.
    await dialogPage.forgotPasswordLink.click();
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
    const frame = page.frameLocator('#signin-frame');
    await expect(frame.locator('html[data-ready] #verify-form')).toBeVisible({ timeout: 10000 });
    await frame.locator('#code').fill(await code(second, 'add_email'));
    await frame.locator('#verify-btn').click();

    // Signed in as the new address; no password screen of any kind (71vt).
    await page.waitForSelector('#success-screen.active, #password-screen.active, #create-screen.active, #error-screen.active, #verify-screen.active', { timeout: 20000 });
    await expect(page.locator('#success-screen')).toHaveClass(/active/);
    await expect(page.locator('#set-password-screen')).toHaveCount(0);
  });

  test('a one-address account with a password signs in a new browser on the code alone', async ({ dialogPage, request }) => {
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
    await dialogPage.waitForSuccess();
  });

  // A mailed code proves the address and its certs are issued, but the
  // dialog does not sign in until the browser is on the account: with two
  // addresses one code is short of the rule, so the dialog shows its
  // add-this-browser step (the only one there is).
  const proveByCode = async (d: any, request: any, baseUrl: string, email: string) => {
    await d.goto('http://example.com');
    await d.enterEmail(email);
    await d.waitForScreen('verify');
    const code = (await (await request.get(
      `${baseUrl}/wsapi/test/pending_verification?email=${encodeURIComponent(email)}&type=mailbox_proof`
    )).json()).code;
    await d.enterVerificationCode(code);
    await d.page.locator('#enrol-screen.active').waitFor();
    await expect(d.page.locator('#enrol-code')).not.toHaveText('···-···');
  };

  test('one mailed code of two addresses: the password adds the browser', async ({ dialogPage, request, browser }) => {
    const email = generateTestEmail();
    const password = generateTestPassword();
    const baseUrl = process.env.BROKER_URL || 'http://localhost:3000';
    await twoAddressAccount(browser, baseUrl, email, password);
    await proveByCode(dialogPage, request, baseUrl, email);
    await expect(dialogPage.page.locator('#enrol-not-mine')).toBeVisible();
    await dialogPage.page.locator('#enrol-other').click();
    await dialogPage.page.locator('#enrol-password').fill(password);
    await dialogPage.page.locator('#enrol-password-form button[type=submit]').click();
    await dialogPage.waitForSuccess();
  });

  test('one mailed code of two addresses: cancelling does not sign in', async ({ dialogPage, request, browser }) => {
    const email = generateTestEmail();
    const baseUrl = process.env.BROKER_URL || 'http://localhost:3000';
    await twoAddressAccount(browser, baseUrl, email, generateTestPassword());
    await proveByCode(dialogPage, request, baseUrl, email);
    await dialogPage.page.locator('#enrol-cancel').click();
    await dialogPage.waitForScreen('error');
    await expect(dialogPage.page.locator('#error-screen')).toContainText('was not added to your account');
  });

  test('one mailed code of two addresses: "Not your account?" moves the address and signs in', async ({ dialogPage, request, browser }) => {
    const email = generateTestEmail();
    const password = generateTestPassword();
    const baseUrl = process.env.BROKER_URL || 'http://localhost:3000';
    await twoAddressAccount(browser, baseUrl, email, password);
    await proveByCode(dialogPage, request, baseUrl, email);
    await dialogPage.page.locator('#enrol-not-mine').click();
    await dialogPage.page.locator('#new-account-go').click();
    await dialogPage.waitForSuccess();
    // The old password no longer opens the address.
    const r = await request.post(`${baseUrl}/wsapi/authenticate_user`, { data: { email, pass: password } });
    expect(r.ok()).toBeFalsy();
  });

  test('one mailed code of two addresses: "Forgot your password?" resets from that proof', async ({ dialogPage, request, browser }) => {
    test.setTimeout(90000); // sets up an account, then two page loads and two password hashes
    const email = generateTestEmail();
    const baseUrl = process.env.BROKER_URL || 'http://localhost:3000';
    await twoAddressAccount(browser, baseUrl, email, generateTestPassword());
    await proveByCode(dialogPage, request, baseUrl, email);
    await dialogPage.page.locator('#enrol-other').click();
    await dialogPage.page.locator('#enrol-forgot').click();
    // The sign-in page takes the new password; no second code is mailed.
    const sf = dialogPage.signin;
    await sf.locator('#newpass-form').waitFor();
    await sf.locator('#newpass').fill('a-brand-new-password');
    await sf.locator('#newpass2').fill('a-brand-new-password');
    await sf.locator('#newpass-btn').click();
    // Two addresses: the reset waits for the other one to be proved.
    await dialogPage.page.locator('#prove-identities-screen.active').waitFor();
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
    await addSecondAddress(ctxA.request, baseUrl);

    // Browser B: a new browser proves the mailbox by code. One code of two
    // addresses is short of the rule, so the dialog shows the approval code.
    const ctxB = await browser.newContext();
    const b = new DialogPage(await ctxB.newPage());
    await proveByCode(b, ctxB.request, baseUrl, email);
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
    await expect(dialogPage.createPasswordError).toHaveText('Passwords do not match.');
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
    await expect(dialogPage.createScreen).toBeVisible();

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

    // Still on the code step, with the reason shown.
    await expect(dialogPage.verifyError).not.toHaveText('');
    await expect(dialogPage.verifyScreen).toBeVisible();
  });

  test('back from the choose-a-password step, then cancel, returns to the email screen', async ({ dialogPage }) => {
    const newEmail = generateTestEmail();
    await dialogPage.goto('http://example.com');

    // Reach the sign-in-code screen via the hatch
    await dialogPage.openSigninCodeScreen(newEmail);

    // Back is the password step; cancelling there leaves the sign-in page.
    await dialogPage.signin.locator('#newpass-back').click();
    await dialogPage.waitForScreen('password');
    await dialogPage.signin.locator('#login-cancel').click();

    // Should return to email screen
    await dialogPage.waitForScreen('email');
    await expect(dialogPage.emailInput).toBeVisible();
  });

  test('back from the code step returns to the password step', async ({ dialogPage }) => {
    const newEmail = generateTestEmail();
    const password = generateTestPassword();

    await dialogPage.goto('http://example.com');

    // Sign up
    await dialogPage.signUpNewUser(newEmail, password);
    await dialogPage.waitForScreen('verify');

    await dialogPage.signin.locator('#scode-back').click();
    await dialogPage.waitForScreen('password');
  });
});
