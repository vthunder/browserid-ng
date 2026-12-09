import { Page, Locator, FrameLocator, expect } from '@playwright/test';

/**
 * Page object for the BrowserID dialog
 */
export class DialogPage {
  readonly page: Page;
  /** The issuer's sign-in page, embedded by the dialog (bean wmcl). */
  readonly signin: FrameLocator;

  // Screens
  readonly loadingScreen: Locator;
  readonly emailScreen: Locator;
  readonly passwordScreen: Locator;
  readonly createScreen: Locator;
  readonly verifyScreen: Locator;
  readonly successScreen: Locator;
  readonly errorScreen: Locator;
  readonly pickEmailScreen: Locator;

  // Email screen elements
  readonly emailInput: Locator;
  readonly emailNextButton: Locator;
  readonly emailError: Locator;

  // Password screen elements (existing user)
  readonly passwordInput: Locator;
  readonly signInButton: Locator;
  readonly passwordError: Locator;
  readonly forgotPasswordLink: Locator;
  readonly emailCodeLink: Locator;

  // Create account screen (new user)
  readonly createPasswordInput: Locator;
  readonly confirmPasswordInput: Locator;
  readonly createAccountButton: Locator;
  readonly createPasswordError: Locator;

  // Verification screen
  readonly verificationCodeInput: Locator;
  readonly verifyButton: Locator;
  readonly verifyError: Locator;

  // General elements
  readonly cancelButton: Locator;
  readonly backButton: Locator;
  readonly rpName: Locator;

  constructor(page: Page) {
    this.page = page;

    // Screens
    this.loadingScreen = page.locator('#loading.active');
    this.emailScreen = page.locator('#email-screen');
    this.signin = page.frameLocator('#signin-frame');
    this.passwordScreen = this.signin.locator('html[data-ready] #login-form');
    this.createScreen = this.signin.locator('html[data-ready] #newpass-form');
    this.verifyScreen = this.signin.locator('html[data-ready] #mcode-form:visible, html[data-ready] #scode-form:visible');
    this.successScreen = page.locator('#success-screen');
    this.errorScreen = page.locator('#error-screen');
    this.pickEmailScreen = page.locator('#pick-email-screen');

    // Email screen
    this.emailInput = page.locator('#email');
    this.emailNextButton = page.locator('#email-form button[type="submit"]');
    this.emailError = page.locator('#email-error');

    // Password screen (existing user)
    this.passwordInput = this.signin.locator('#password');
    this.signInButton = this.signin.locator('#login-btn');
    this.passwordError = this.signin.locator('#login-err');
    this.forgotPasswordLink = this.signin.locator('#login-forgot');
    this.emailCodeLink = this.signin.locator('#login-code');

    // Create account screen
    this.createPasswordInput = this.signin.locator('#newpass');
    this.confirmPasswordInput = this.signin.locator('#newpass2');
    this.createAccountButton = this.signin.locator('#newpass-btn');
    this.createPasswordError = this.signin.locator('#newpass-err');

    // Verification screen
    this.verificationCodeInput = this.signin.locator('#mcode:visible, #scode:visible');
    this.verifyButton = this.signin.locator('#mcode-btn:visible, #scode-btn:visible');
    this.verifyError = this.signin.locator('#mcode-err:visible, #scode-err:visible');

    // General - use :visible to only match visible elements
    this.cancelButton = page.locator('button.cancel:visible');
    this.backButton = page.locator('button.back:visible');
    this.rpName = page.locator('.rp-name').first();
  }

  /**
   * Navigate to the dialog and wait for it to initialize
   * @param origin - The RP origin to pass to the dialog
   */
  async goto(origin: string = 'http://example.com') {
    await this.page.goto(`/dialog/dialog.html?origin=${encodeURIComponent(origin)}`);
    // Wait for dialog to initialize (email screen to become active)
    await this.page.waitForSelector('#email-screen.active', { timeout: 10000 });
  }

  /**
   * Wait for a specific screen to become active
   */
  async waitForScreen(screenId: 'email' | 'password' | 'create' | 'verify' | 'success' | 'error' | 'pick-email') {
    // Password, choose-a-password and code steps are the embedded sign-in
    // page's; the rest are the dialog's own screens.
    const inFrame = { password: this.passwordScreen, create: this.createScreen, verify: this.verifyScreen } as Record<string, Locator>;
    if (inFrame[screenId]) { await inFrame[screenId].waitFor({ state: 'visible', timeout: 10000 }); return; }
    await this.page.waitForSelector(`#${screenId}-screen.active`, { timeout: 10000 });
  }

  /**
   * Enter email and click Next
   */
  async enterEmail(email: string) {
    await this.emailInput.fill(email);
    await this.emailNextButton.click();
  }

  /**
   * Sign in as existing user (from email screen)
   */
  /**
   * After entering a plain-mailbox address on a browser that has not used a
   * password for it: the dialog mails a code and shows the code screen
   * (bean zjyw). "I have a password" leads to the password screen. Also
   * tolerates landing on the password screen directly.
   */
  async coldToPassword() {
    await this.signin.locator('html[data-ready] #mcode-form:visible, html[data-ready] #login-form:visible').waitFor({ timeout: 10000 });
    if (await this.signin.locator('#mcode-password').isVisible()) {
      await this.signin.locator('#mcode-password').click();
    }
    await this.waitForScreen('password');
  }

  async signInExistingUser(email: string, password: string) {
    // Enter email
    await this.enterEmail(email);

    // Code screen first; the password is one link away
    await this.coldToPassword();

    // Enter password and sign in
    await this.passwordInput.fill(password);
    await this.signInButton.click();
  }

  /**
   * From the email screen, reach the choose-a-password code screen: the
   * reset lane, which also makes an account with a password for a new
   * address. Reached by "I have a password" then "Forgot your password?".
   */
  async openSigninCodeScreen(email: string) {
    await this.enterEmail(email);
    await this.coldToPassword();
    await this.forgotPasswordLink.click();
    await this.waitForScreen('create');
  }

  /**
   * Sign up as new user (from email screen, without verification)
   */
  async signUpNewUser(email: string, password: string) {
    await this.openSigninCodeScreen(email);

    // Enter passwords
    await this.createPasswordInput.fill(password);
    await this.confirmPasswordInput.fill(password);
    await this.createAccountButton.click();
  }

  /**
   * Enter verification code
   */
  async enterVerificationCode(code: string) {
    await this.verificationCodeInput.fill(code);
    await this.verifyButton.click();
  }

  /**
   * Full new user registration with verification
   */
  async registerNewUser(email: string, password: string, verificationCode: string) {
    await this.signUpNewUser(email, password);
    await this.waitForScreen('verify');
    await this.enterVerificationCode(verificationCode);
  }

  /**
   * Wait for sign-in to complete (success screen)
   */
  async waitForSuccess() {
    await this.waitForScreen('success');
  }

  /**
   * Check if we're on the success screen
   */
  async isOnSuccessScreen(): Promise<boolean> {
    return this.successScreen.isVisible();
  }

  /**
   * Check if we're on the error screen
   */
  async isOnErrorScreen(): Promise<boolean> {
    return this.errorScreen.isVisible();
  }

  /**
   * Get the error message displayed on the password screen
   */
  async getPasswordError(): Promise<string> {
    return await this.passwordError.textContent() || '';
  }

  /**
   * Get the error message displayed on the verify screen
   */
  async getVerifyError(): Promise<string> {
    return await this.verifyError.textContent() || '';
  }

  /**
   * Click cancel button
   */
  async cancel() {
    await this.cancelButton.first().click();
  }
}
