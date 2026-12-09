/**
 * Google and Bluesky sign-in through the dialog (bean wmcl).
 *
 * The local broker has no Google or Bluesky bridge, so discovery is stubbed
 * to say the address is bridge-proven and the provider window is faked. The
 * fake does what the real hop leaves behind: a broker session for the
 * address (here by the account password), then the result the dialog waits
 * for. The session, the issuing and the registry step behind it stay real.
 */
import { test, expect, BrowserContext, Page } from '@playwright/test';

const PASSWORD = 'e2e-password-1';
const unique = (tag: string) => `${tag}-${Date.now()}-${Math.floor(Math.random() * 1e6)}@example.com`;

async function createAccount(context: BrowserContext, baseURL: string, email: string) {
  const r1 = await context.request.post(`${baseURL}/wsapi/stage_signin_code`, { data: { email, pass: PASSWORD } });
  expect(r1.ok()).toBeTruthy();
  const pending = await (await context.request.get(
    `${baseURL}/wsapi/test/pending_verification?email=${encodeURIComponent(email)}&type=signin_code`)).json();
  const r2 = await context.request.post(`${baseURL}/wsapi/complete_signin_code`, { data: { email, token: pending.code } });
  expect(r2.ok()).toBeTruthy();
  await context.clearCookies();
}

async function stubDiscovery(context: BrowserContext, email: string, proof: 'oidc' | 'atproto', claim: string) {
  await context.route('**/wsapi/address_info**', (route) =>
    route.fulfill({
      contentType: 'application/json',
      body: JSON.stringify({ type: 'secondary', issuer: 'localhost:3000', disabled: false, normalizedEmail: email, proof, claim }),
    }));
}

// What every fake provider window does first: leave a broker session for
// the address, as the real callback does.
const signInScript = (email: string) => `
  await fetch('/wsapi/authenticate_user', { method: 'POST', credentials: 'same-origin',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: ${JSON.stringify(email)}, pass: ${JSON.stringify(PASSWORD)} }) });`;

/** Google: the window ends on the broker's resume page, which broadcasts. */
async function fakeGooglePopup(context: BrowserContext, email: string, opened: { n: number }) {
  await context.route('**/oidc/claim**', (route) => {
    opened.n++;
    return route.fulfill({
      contentType: 'text/html',
      body: `<html><body><script>(async () => {${signInScript(email)}
        const chan = new BroadcastChannel('browserid:oidc_claim_resume');
        let n = 0;
        const t = setInterval(() => {
          chan.postMessage({ type: 'browserid:oidc_claim_result', nonce: 't' + n, ok: true, email: ${JSON.stringify(email)} });
          if (++n > 20) clearInterval(t);
        }, 200);
      })();</script></body></html>`,
    });
  });
}

async function openDialog(page: Page, baseURL: string, email: string) {
  await page.goto(`${baseURL}/dialog/dialog.html?origin=${encodeURIComponent('http://example.com')}`);
  await page.waitForSelector('#email-screen.active');
  await page.fill('#email', email);
  await page.click('#email-form button[type="submit"]');
}

test.describe('dialog: Google and Bluesky sign-in', () => {
  test('Google, in its own window: one step from the address to signed in', async ({ context, page, baseURL }) => {
    const email = unique('g-popup');
    await createAccount(context, baseURL!, email);
    await stubDiscovery(context, email, 'oidc', `${baseURL}/oidc/claim`);
    const opened = { n: 0 };
    await fakeGooglePopup(context, email, opened);

    await openDialog(page, baseURL!, email);
    await page.waitForSelector('#success-screen.active', { timeout: 20000 });
    expect(opened.n).toBe(1);
  });

  test('Google, where the whole window navigates (redirect mode): returns to the site signed in', async ({ context, page, baseURL }) => {
    const email = unique('g-redirect');
    await createAccount(context, baseURL!, email);
    await stubDiscovery(context, email, 'oidc', `${baseURL}/oidc/claim`);
    // Top-level this time: sign in, then land on the dialog's resume entry
    // as the broker's callback does.
    await context.route('**/oidc/claim**', (route) =>
      route.fulfill({
        contentType: 'text/html',
        body: `<html><body><script>(async () => {${signInScript(email)}
          location.replace('/dialog/dialog.html?resume=oidc_claim#email=' + encodeURIComponent(${JSON.stringify(email)}) + '&status=ok');
        })();</script></body></html>`,
      }));
    await context.route('**/wallet-return**', (route) =>
      route.fulfill({ contentType: 'text/html', body: '<html><body>back at the site</body></html>' }));

    await page.goto(`${baseURL}/dialog/dialog.html?rp_redirect=1`
      + `&rp_origin=${encodeURIComponent(baseURL!)}`
      + `&return_to=${encodeURIComponent(baseURL + '/wallet-return')}`
      + `&login_hint=${encodeURIComponent(email)}&state=t1`);
    await page.waitForURL((u) => u.pathname === '/wallet-return', { timeout: 30000 });
    expect(new URL(page.url()).hash).toContain('browserid=');
  });

  test('Bluesky, in its own window: the attestation is redeemed and sign-in completes', async ({ context, page, baseURL }) => {
    const email = unique('b-popup');
    await createAccount(context, baseURL!, email);
    await stubDiscovery(context, email, 'atproto', `${baseURL}/fake-bsky-claim`);
    let redeemed = 0;
    await context.route('**/wsapi/complete_handle_claim', (route) => {
      redeemed++;
      return route.fulfill({ contentType: 'application/json', body: JSON.stringify({ success: true }) });
    });
    await context.route('**/fake-bsky-claim**', (route) =>
      route.fulfill({
        contentType: 'text/html',
        body: `<html><body><script>(async () => {${signInScript(email)}
          window.opener.postMessage({ type: 'browserid:handle_attestation', email: ${JSON.stringify(email)}, attestation: 'fake.attestation' }, location.origin);
        })();</script></body></html>`,
      }));

    await openDialog(page, baseURL!, email);
    await page.waitForSelector('#success-screen.active', { timeout: 20000 });
    expect(redeemed).toBe(1);
  });

  test('Google, window blocked: the page offers a button, and its click opens the window', async ({ context, page, baseURL }) => {
    const email = unique('g-blocked');
    await createAccount(context, baseURL!, email);
    await stubDiscovery(context, email, 'oidc', `${baseURL}/oidc/claim`);
    const opened = { n: 0 };
    await fakeGooglePopup(context, email, opened);
    // The dialog's own window may not open anything (no click the browser
    // still honours); the embedded page's button can.
    await page.addInitScript(() => {
      if (window.top === window && !window.opener) window.open = () => null;
    });

    await openDialog(page, baseURL!, email);
    const frame = page.frameLocator('#signin-frame');
    await expect(frame.locator('html[data-ready] #bridge-btn')).toContainText('Continue with Google', { timeout: 15000 });
    await expect(frame.locator('#subtitle')).toContainText('blocked');
    expect(opened.n).toBe(0);
    await frame.locator('#bridge-btn').click();
    await page.waitForSelector('#success-screen.active', { timeout: 20000 });
    expect(opened.n).toBe(1);
  });

  test('Google, account has a password: the page asks for it once, then goes to Google again', async ({ context, page, baseURL }) => {
    const email = unique('g-pw');
    await createAccount(context, baseURL!, email);
    await stubDiscovery(context, email, 'oidc', `${baseURL}/oidc/claim`);
    // First window: refused as the broker refuses an unlinked password
    // account. Later windows: attached.
    let n = 0;
    await context.route('**/oidc/claim**', (route) => {
      const first = n++ === 0;
      const result = first ? { ok: false, email, reason: 'password required' } : { ok: true, email };
      return route.fulfill({
        contentType: 'text/html',
        body: `<html><body><script>(async () => {
          const chan = new BroadcastChannel('browserid:oidc_claim_resume');
          let n = 0;
          const t = setInterval(() => {
            chan.postMessage(Object.assign({ type: 'browserid:oidc_claim_result', nonce: 't' + n }, ${JSON.stringify(result)}));
            if (++n > 20) clearInterval(t);
          }, 200);
        })();</script></body></html>`,
      });
    });

    await openDialog(page, baseURL!, email);
    const frame = page.frameLocator('#signin-frame');
    await expect(frame.locator('html[data-ready] #login-form')).toBeVisible({ timeout: 15000 });
    await expect(frame.locator('#login-err')).toContainText('Confirm your password');
    await frame.locator('#password').fill(PASSWORD);
    await frame.locator('#login-btn').click();
    await page.waitForSelector('#success-screen.active', { timeout: 20000 });
    expect(n).toBe(2);
  });

  test('Bluesky, where the whole window navigates (redirect mode): the attestation comes back and is redeemed', async ({ context, page, baseURL }) => {
    const email = unique('b-redirect');
    await createAccount(context, baseURL!, email);
    await stubDiscovery(context, email, 'atproto', `${baseURL}/fake-bsky-claim`);
    let redeemed = 0;
    await context.route('**/wsapi/complete_handle_claim', (route) => {
      redeemed++;
      return route.fulfill({ contentType: 'application/json', body: JSON.stringify({ success: true }) });
    });
    // Top-level: sign in, then go to the return_url the dialog named.
    await context.route('**/fake-bsky-claim**', (route) =>
      route.fulfill({
        contentType: 'text/html',
        body: `<html><body><script>(async () => {${signInScript(email)}
          const f = new URLSearchParams(location.hash.slice(1));
          location.replace(f.get('return_url') + '#email=' + encodeURIComponent(f.get('email')) + '&handle_attestation=fake.attestation');
        })();</script></body></html>`,
      }));
    await context.route('**/wallet-return**', (route) =>
      route.fulfill({ contentType: 'text/html', body: '<html><body>back at the site</body></html>' }));

    await page.goto(`${baseURL}/dialog/dialog.html?rp_redirect=1`
      + `&rp_origin=${encodeURIComponent(baseURL!)}`
      + `&return_to=${encodeURIComponent(baseURL + '/wallet-return')}`
      + `&login_hint=${encodeURIComponent(email)}&state=t2`);
    await page.waitForURL((u) => u.pathname === '/wallet-return', { timeout: 30000 });
    expect(new URL(page.url()).hash).toContain('browserid=');
    expect(redeemed).toBe(1);
  });

  test('Bluesky, window closed without finishing: the page says so and offers to try again', async ({ context, page, baseURL }) => {
    const email = unique('b-closed');
    await createAccount(context, baseURL!, email);
    await stubDiscovery(context, email, 'atproto', `${baseURL}/fake-bsky-claim`);
    await context.route('**/fake-bsky-claim**', (route) =>
      route.fulfill({ contentType: 'text/html', body: '<html><body><script>window.close()</script></body></html>' }));

    await openDialog(page, baseURL!, email);
    const frame = page.frameLocator('#signin-frame');
    await expect(frame.locator('#bridge-err')).toContainText('window was closed', { timeout: 15000 });
    await expect(frame.locator('#bridge-btn')).toBeEnabled();
    await expect(page.locator('#password-screen, #claim-continue-screen')).toHaveCount(0);
  });
});
