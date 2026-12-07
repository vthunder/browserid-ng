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

    // Nothing is issued: the person is asked to add the browser.
    await dialogPage.page.waitForSelector('#mailbox-enrol-screen.active');
    await expect(dialogPage.page.locator('#mailbox-enrol-password')).toBeVisible();
    await expect(dialogPage.page.locator('#mailbox-enrol-not-mine')).toBeVisible();

    // The password finishes the sign-in.
    await dialogPage.page.click('#mailbox-enrol-password');
    await dialogPage.waitForScreen('password');
    await dialogPage.passwordInput.fill(password);
    await dialogPage.signInButton.click();
    await dialogPage.waitForSuccess();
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
