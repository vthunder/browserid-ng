import { test as base, expect } from '@playwright/test';
import { DialogPage } from '../pages/dialog';

// Extend base test with our fixtures
export const test = base.extend<{
  dialogPage: DialogPage;
  brokerApi: BrokerApi;
}>({
  dialogPage: async ({ page }, use) => {
    const dialogPage = new DialogPage(page);
    await use(dialogPage);
  },

  brokerApi: async ({ request }, use) => {
    const api = new BrokerApi(request);
    await use(api);
  },
});

export { expect };

/**
 * API client for interacting with broker directly
 */
class BrokerApi {
  private request: any;
  private baseUrl: string;
  private verificationCodes: Map<string, string> = new Map();

  constructor(request: any) {
    this.request = request;
    this.baseUrl = process.env.BROKER_URL || 'http://localhost:3000';
  }

  /**
   * Stage a new user and capture the verification code
   * Note: In real tests, you'd need a way to capture the email/code
   * For now, we'll use the API directly
   */
  async stageUser(email: string, password: string): Promise<{ success: boolean }> {
    const response = await this.request.post(`${this.baseUrl}/wsapi/stage_signin_code`, {
      data: { email, pass: password },
    });
    return response.json();
  }

  /**
   * Complete user creation with verification code
   */
  async completeUserCreation(token: string, email: string): Promise<{ success: boolean }> {
    const response = await this.request.post(`${this.baseUrl}/wsapi/complete_signin_code`, {
      data: { email, token },
    });
    return response.json();
  }

  /**
   * Authenticate a user
   */
  async authenticate(email: string, password: string): Promise<{ success: boolean }> {
    const response = await this.request.post(`${this.baseUrl}/wsapi/authenticate_user`, {
      data: { email, pass: password },
    });
    return response.json();
  }

  /**
   * Get session context
   */
  async getSessionContext(): Promise<{ authenticated: boolean; csrf_token?: string }> {
    const response = await this.request.get(`${this.baseUrl}/wsapi/session_context`);
    return response.json();
  }

  /**
   * Check address info
   */
  async getAddressInfo(email: string): Promise<{ state: string; type: string }> {
    const response = await this.request.get(
      `${this.baseUrl}/wsapi/address_info?email=${encodeURIComponent(email)}`
    );
    return response.json();
  }

  /**
   * Get pending verification code (for E2E testing)
   */
  async getPendingVerification(
    email: string,
    type: 'signin_code' | 'add_email' = 'signin_code'
  ): Promise<{ success: boolean; code?: string }> {
    const response = await this.request.get(
      `${this.baseUrl}/wsapi/test/pending_verification?email=${encodeURIComponent(email)}&type=${type}`
    );
    return response.json();
  }

  /**
   * Create a verified user (for testing sign-in flows)
   */
  async createVerifiedUser(email: string, password: string): Promise<boolean> {
    // Stage the user
    const stageResult = await this.stageUser(email, password);
    if (!stageResult.success) {
      return false;
    }

    // Get the verification code
    const pendingResult = await this.getPendingVerification(email, 'signin_code');
    if (!pendingResult.success || !pendingResult.code) {
      return false;
    }

    // Complete registration
    const completeResult = await this.completeUserCreation(pendingResult.code, email);
    return completeResult.success;
  }

  /**
   * Logout
   */
  async logout(): Promise<void> {
    const sc = await this.getSessionContext();
    await this.request.post(`${this.baseUrl}/wsapi/logout`, {
      data: { csrf: sc.csrf_token },
    });
  }
}

/**
 * Sign this browser out the way a person does at /account: revoke and
 * forget its login key, then end the issuer's session. Ending only the
 * cookie session does not sign a browser out: the login key is what keeps
 * it signed in (bean wmcl). `page` is a loaded dialog page.
 */
export async function signOutOfBrowser(page: import('@playwright/test').Page): Promise<void> {
  await page.evaluate(async () => {
    const R = (window as any).Registry;
    try {
      if (R && await R.openStored(true)) {
        await R.call('POST', '/api/v1/login-keys/revoke', { kid: R.loginKid() });
        await R.forgetLoginKey();
      }
    } catch (e) { /* no key here */ }
    const sc = await fetch('/wsapi/session_context', { credentials: 'include' }).then((r) => r.json());
    await fetch('/wsapi/logout', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ csrf: sc.csrf_token }),
    });
  });
}

/**
 * Generate a unique test email
 */
export function generateTestEmail(): string {
  const timestamp = Date.now();
  const random = Math.random().toString(36).substring(7);
  return `test-${timestamp}-${random}@example.com`;
}

/**
 * Generate a valid test password
 */
export function generateTestPassword(): string {
  return 'TestPassword123!';
}

/**
 * From the signed-out /account page: the address, then the dialog signs in
 * (bean wmcl) with the account password on the embedded sign-in page and
 * returns to /account.
 */
export async function accountPasswordSignIn(page: any, email: string, pass: string) {
  await page.fill('#si-email', email);
  await page.click('#si-btn');
  const sf = page.frameLocator('#signin-frame');
  await sf.locator('html[data-ready] #mcode-form:visible, html[data-ready] #login-form:visible').waitFor({ timeout: 15000 });
  if (await sf.locator('#mcode-password').isVisible()) await sf.locator('#mcode-password').click();
  await sf.locator('#password').fill(pass);
  await sf.locator('#login-btn').click();
  await page.waitForURL((u: URL) => u.pathname === '/account', { timeout: 20000 });
}

/**
 * Gives the account signed in on `request` (the cookie of a browser that
 * signed up through the dialog, so it is an enrolled device) a second
 * mailbox address. One mailed code is then short of the account's
 * add-a-device rule, and a new browser meets the add-this-device step.
 */
export async function addSecondAddress(request: import('@playwright/test').APIRequestContext, baseUrl: string): Promise<string> {
  const second = generateTestEmail();
  const csrf = (await (await request.get(`${baseUrl}/wsapi/session_context`)).json()).csrf_token || '';
  const staged = await request.post(`${baseUrl}/wsapi/stage_email`, { data: { email: second, csrf } });
  if (!staged.ok()) throw new Error(`stage_email: ${staged.status()} ${await staged.text()}`);
  const pending = await (await request.get(
    `${baseUrl}/wsapi/test/pending_verification?email=${encodeURIComponent(second)}&type=add_email`)).json();
  const done = await request.post(`${baseUrl}/wsapi/complete_email_addition`, { data: { email: second, token: pending.code, csrf } });
  if (!done.ok()) throw new Error(`complete_email_addition: ${done.status()} ${await done.text()}`);
  return second;
}

/**
 * An account with a password and two mailbox addresses, made by signing up
 * through the dialog in a browser of its own (closed afterwards).
 */
export async function twoAddressAccount(browser: import('@playwright/test').Browser, baseUrl: string, email: string, pass: string): Promise<void> {
  const { DialogPage } = await import('../pages/dialog');
  const ctx = await browser.newContext();
  const d = new DialogPage(await ctx.newPage());
  await d.goto('http://example.com');
  await d.signUpNewUser(email, pass);
  await d.waitForScreen('verify');
  const pending = await (await ctx.request.get(
    `${baseUrl}/wsapi/test/pending_verification?email=${encodeURIComponent(email)}&type=signin_code`)).json();
  await d.enterVerificationCode(pending.code);
  await d.waitForSuccess();
  await addSecondAddress(ctx.request, baseUrl);
  await ctx.close();
}
