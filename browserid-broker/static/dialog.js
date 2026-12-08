/*
 * BrowserID-NG Dialog Logic
 * Based on Mozilla Persona (MPL 2.0) — the original account-based login flow
 * (broker session, email chooser over ALL account identities, password /
 * create-account / verify / reset screens), completing on the DEVICE-CERT
 * model: the broker session issues a device+config cert pair (/device/issue),
 * the device key mints a fresh access cert (/access/mint), the config key
 * signs the login warrant, and the RP receives the 4-object presentation
 * `access_cert~assertion~warrant~config_cert`. Primary-IdP identities get
 * their pair from the IdP's device-authorization popup instead.
 */

(function() {
  'use strict';

  // Set storageCheck bit so communication_iframe knows localStorage is accessible
  try {
    localStorage.storageCheck = "true";
  } catch (e) {
    // localStorage may not be available (iOS privacy mode, etc.)
  }

  // State
  let state = {
    email: null,
    origin: null,
    callback: null,
    winchanCallback: null,  // WinChan response callback
    emails: [],
    proofs: null,  // per-address proof classes (listEmails) — keystore hygiene input
    derived: {},  // subordinate identity -> controlling parent email (mingo-cm8z)
    agents: [],       // agent identities (subset of emails) — collapsed section in the picker
    publicNames: {},  // agent identity -> public display name (shown in the picker + success)
    newEmail: null,  // Email being added to account
    pendingAddressInfo: null,  // Stored addressInfo for transition flows
    acceptedFallbacks: null,   // RP's accepted fallback IdPs (spec §8.1); null = default {this broker}
    brokerDomain: null,        // this broker's own issuer domain (from session_context)
    sboSign: false,  // RP's signing-grant request: false | { audiences, scopes } (spec §7.5)
    kind: 'login',   // request kind (spec §7.3, request-kinds): login | warrant | signature
    request: null,   // the kind's args as the page passed them (normalized in readRequest)
    pendingPresentation: null,  // presentation held while showing the SBO consent screen
    provisionEmail: null,  // RP asked to provision/sign in a SPECIFIC identity (skip the chooser)
    parentHint: null,      // with provisionEmail: the identity it derives from, honoured only from the identity's own domain
    loginHint: null,  // caller pre-filled the email (e.g. /account) → skip the email screen
    pendingPrimary: null,  // {email, info, keys} while waiting on tap-to-continue
    pendingClaim: null,    // {email, info} while waiting on claim tap-to-continue
    // Full-page redirect mode (Arc / blocked popups): {returnTo, state}. The
    // response navigates back to the RP with the payload in the fragment
    // instead of using WinChan/postMessage.
    redirect: null
  };

  // API endpoints (relative to current origin)
  const API = {
    sessionContext: '/wsapi/session_context',
    stageSigninCode: '/wsapi/stage_signin_code',
    completeSigninCode: '/wsapi/complete_signin_code',
    stageMailboxCode: '/wsapi/stage_mailbox_code',
    completeMailboxCode: '/wsapi/complete_mailbox_code',
    mailboxTransfer: '/wsapi/mailbox_transfer',
    mailboxAdmit: '/wsapi/mailbox_admit',
    mailboxReset: '/wsapi/mailbox_reset',
    authenticate: '/wsapi/authenticate_user',
    listEmails: '/wsapi/list_emails',
    deviceIssue: '/device/issue',
    browserHolder: '/wsapi/browser_holder',
    accessMint: '/access/mint',
    setPassword: '/wsapi/set_password',
    addressInfo: '/wsapi/address_info',
    stageEmail: '/wsapi/stage_email',
    completeEmailAddition: '/wsapi/complete_email_addition',
    completeHandleClaim: '/wsapi/complete_handle_claim'
  };

  // DOM elements
  const screens = {
    loading: document.getElementById('loading'),
    email: document.getElementById('email-screen'),
    password: document.getElementById('password-screen'),
    create: document.getElementById('create-screen'),
    verify: document.getElementById('verify-screen'),
    setPassword: document.getElementById('set-password-screen'),
    pickEmail: document.getElementById('pick-email-screen'),
    addEmail: document.getElementById('add-email-screen'),
    addEmailVerify: document.getElementById('add-email-verify-screen'),
    primaryTransition: document.getElementById('primary-transition-screen'),
    primaryAuthContinue: document.getElementById('primary-auth-continue-screen'),
    claimContinue: document.getElementById('claim-continue-screen'),
    managedConsent: document.getElementById('managed-consent-screen'),
    proveIdentities: document.getElementById('prove-identities-screen'),
    enrol: document.getElementById('enrol-screen'),
    newAccount: document.getElementById('new-account-screen'),
    takeover: document.getElementById('takeover-screen'),
    sboConsent: document.getElementById('sbo-consent-screen'),
    signPrompt: document.getElementById('sign-prompt-screen'),
    admission: document.getElementById('admission-screen'),
    provision: document.getElementById('provision-screen'),
    success: document.getElementById('success-screen'),
    error: document.getElementById('error-screen')
  };

  // Screens where the FedCM "auto sign-in next time" checkbox belongs — the
  // ones that complete a sign-in and return a presentation.
  const FEDCM_OPTIN_SCREENS = { pickEmail: 1, password: 1, verify: 1 };

  // The checkbox lives outside the screen cards in markup; each .screen is
  // absolutely-positioned, so we MOVE the one checkbox element into the active
  // sign-in screen's .content so it's actually visible inside the card.
  function placeFedcmOptin(screenId) {
    const row = document.getElementById('fedcm-optin-row');
    if (!row || !state.fedcm) return;
    if (FEDCM_OPTIN_SCREENS[screenId]) {
      const content = screens[screenId] && screens[screenId].querySelector('.content');
      if (content) {
        // On the pick screen the checkbox sits between the Sign in button and
        // the bottom links row; elsewhere it goes at the end of the card.
        const links = content.querySelector('.links-split');
        if (links) links.parentNode.insertBefore(row, links);
        else content.appendChild(row);
        row.style.display = '';
      }
    } else {
      row.style.display = 'none';
    }
  }

  // "Signed in!" — or "Signed in as Claude" when an agent identity was used.
  function setSuccessHeading() {
    const h = document.getElementById('success-heading');
    if (!h) return;
    const email = state.email;
    if (email && (state.agents || []).includes(email)) {
      const name = state.publicNames[email] || email.slice(0, email.indexOf('@'));
      h.textContent = 'Signed in as ' + name;
    } else {
      h.textContent = 'Signed in!';
    }
  }

  // Screen management
  function showScreen(screenId, loadingText) {
    Object.values(screens).forEach(s => s.classList.remove('active'));
    screens[screenId].classList.add('active');
    if (screenId === 'loading') {
      const t = document.getElementById('loading-text');
      if (t) t.textContent = loadingText || 'Loading...';
    }
    if (screenId === 'success') setSuccessHeading();
    placeFedcmOptin(screenId);
  }

  // The password screen serves two audiences. Flows that KNOW the account
  // exists (session-owned records, claim/mint step-ups) get "Welcome back"
  // and the forgot-password link. The cold optimistic flow (audit M7)
  // deliberately does not know whether an account exists, so the copy stays
  // neutral and the "email me a code" hatch covers new users and
  // password-less accounts. Both directions are always set — the screen is
  // reused across flows. (Plain showScreen('password') re-shows the current
  // mode, e.g. after a failed attempt.)
  function showPasswordScreen(opts) {
    const optimistic = !!(opts && opts.optimistic);
    const heading = document.getElementById('password-heading');
    if (heading) heading.textContent = optimistic ? 'Enter your password' : 'Welcome back';
    const codeRow = document.getElementById('email-code-row');
    if (codeRow) codeRow.hidden = !optimistic;
    // "Forgot your password?" shows in both modes: it is the reset lane
    // (choose a new password, confirm by code), which answers the same
    // whether or not the account exists.
    const forgotRow = document.getElementById('forgot-password-row');
    if (forgotRow) forgotRow.hidden = false;
    showScreen('password');
  }

  // The code screen has two uses: confirming a chosen password (reset, or
  // sign-up with a password), and the cold first step for a plain mailbox
  // (bean zjyw), where the mailed code alone proves the address.
  function showVerifyScreen(opts) {
    const mailbox = !!(opts && opts.mailbox);
    document.getElementById('verify-lead-classic').hidden = mailbox;
    document.getElementById('verify-lead-mailbox').hidden = !mailbox;
    document.getElementById('verify-password-row').hidden = !mailbox;
    document.getElementById('verification-code').value = '';
    document.getElementById('verify-error').textContent = '';
    showScreen('verify');
  }

  // This browser signed in to `email` with a password before: lead with
  // the password next time. A fact kept on the device; the server is never
  // asked whether the account exists or has a password.
  function passwordUsedHere(email) {
    try { return localStorage.getItem('browserid:pw:' + String(email).toLowerCase()) === '1'; } catch (e) { return false; }
  }
  function rememberPasswordUsed(email) {
    try { localStorage.setItem('browserid:pw:' + String(email).toLowerCase(), '1'); } catch (e) { /* best-effort */ }
  }

  // Cold sign-in with a plain mailbox: mail a code and ask for it. Works
  // the same for a new person and an existing account; the server decides
  // what the proof is worth after the code is entered.
  async function startMailboxCode(email) {
    state.email = email;
    state.pendingCreatePass = null;
    document.querySelectorAll('.email-display').forEach(el => el.textContent = email);
    showScreen('loading');
    let problem = '';
    try { await apiCall(API.stageMailboxCode, 'POST', { email }); }
    catch (e) { problem = e.message; }
    state.mailboxProof = true;
    showVerifyScreen({ mailbox: true });
    document.getElementById('verify-error').textContent = problem;
  }

  // The mailbox is proven but that is not enough to add this browser to
  // the account holding the address, and nothing has been issued. The
  // same add-this-browser step as every other sign-in (approval from a
  // signed-in device, or the password); passing it releases the certs.
  // "Not your account?" moves the address to a new account instead.
  async function mailboxAddBrowser(email, account, hasPassword) {
    try {
      const login = await enrolStep(account, email, [], { noPassword: !hasPassword, reset: hasPassword });
      showScreen('loading', 'Finishing sign-in...');
      const r = await apiCall(API.mailboxAdmit, 'POST', { email, login });
      state.registryLoginToken = r.login || null;
      await completeSignIn(email);
    } catch (e) {
      if (e && e.newAccount) {
        try {
          await apiCall(API.mailboxTransfer, 'POST', { email });
          return await completeSignIn(email);
        } catch (e2) {
          return showError('Could not set up a new account: ' + e2.message);
        }
      }
      // "Forgot your password?": the code just entered already proved the
      // mailbox, so only the new password is asked for (no second mail).
      if (e && e.reset) {
        state.resetUnderProof = true;
        return showSigninCodeScreen();
      }
      try { await apiCall('/wsapi/logout', 'POST', {}); } catch (x) { /* best-effort */ }
      if (/cancelled/i.test(String((e && e.message) || e))) return showScreen('email');
      showError('This browser was not added to your account: ' + ((e && e.message) || e));
    }
  }

  // The unified sign-in code screen (dw35/8gqm): choose a password, confirm
  // with a mailed code. One flow for new users, password-less accounts, and
  // forgotten passwords — the server resolves which after the mailbox proof.
  function showSigninCodeScreen() {
    document.getElementById('create-password').value = '';
    document.getElementById('confirm-password').value = '';
    const reset = !!state.resetUnderProof;
    document.getElementById('create-title').textContent = reset ? 'Choose a new password' : 'Get a sign-in code';
    document.getElementById('create-lead').textContent = reset
      ? 'Your email is confirmed. Choose a new password for'
      : "Choose a password, and we'll email a code to";
    document.getElementById('create-submit').textContent = reset ? 'Reset password' : 'Email me a code';
    showScreen('create');
  }

  // After a reset was asked for (by the choose-a-password code lane, or
  // from the add-this-browser step under a mailbox proof). A reset on a
  // multi-identity account waits for more proofs (bean yz4y): prove what
  // this browser already holds; otherwise say what is missing and keep the
  // attempt so a later sign-in can finish it. Then sign in with the new
  // password for a Full session so the mint proceeds; on failure
  // completeSignIn's step-up asks.
  async function finishReset(done) {
    if (done && done.recovery) {
      const finished = await continueRecovery(done.recovery);
      if (!finished) return;
    }
    if (state.pendingCreatePass) {
      const pass = state.pendingCreatePass;
      state.pendingCreatePass = null;
      try {
        await apiCall(API.authenticate, 'POST', { email: state.email, pass, ephemeral: false });
        state.typedPassword = pass;
      } catch (e2) { /* step-up covers it */ }
    }
    await completeSignIn(state.email);
  }

  function showError(message) {
    const errorEl = document.querySelector('.error-message');
    if (errorEl) {
      errorEl.textContent = message;
    } else {
      console.error('Error (no error element):', message);
    }
    showScreen('error');
  }

  // API helpers
  async function apiCall(endpoint, method = 'GET', body = null) {
    const options = {
      method,
      headers: {},
      credentials: 'include'
    };

    if (body) {
      // State-changing wsapi endpoints require the session's CSRF token.
      // Fetched fresh per call: cheap for a login dialog, never stale
      // across the auth transitions that rotate the session.
      if (method === 'POST' && !('csrf' in body)) {
        try {
          const ctx = await (await fetch(API.sessionContext, { credentials: 'include' })).json();
          if (ctx.csrf_token) body = { ...body, csrf: ctx.csrf_token };
        } catch {}
      }
      options.headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(body);
    }

    const response = await fetch(endpoint, options);
    const data = await response.json();

    if (!response.ok && !data.success) {
      throw new Error(data.reason || data.error || 'Request failed');
    }

    return data;
  }

  // Plain JSON POST without the session-CSRF injection (mint endpoints are
  // device-cert-authed, and a primary's mint is cross-origin).
  async function postJson(url, body) {
    const r = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'accept': 'application/json' },
      credentials: url.startsWith('/') ? 'include' : 'omit',
      body: JSON.stringify(body)
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok && !data.success) {
      throw new Error(data.reason || data.error || `request failed (${r.status})`);
    }
    return data;
  }

  // --- JWS toolkit (keystore keys: RSA-PSS, non-extractable) ---------------

  const enc = new TextEncoder();
  const b64urlJson = (o) =>
    btoa(String.fromCharCode(...enc.encode(JSON.stringify(o))))
      .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const JWS_HDR = b64urlJson({ alg: Keystore.JWS_ALG, typ: 'JWT' });
  const nowS = () => Math.floor(Date.now() / 1000);
  const rndHex = () => {
    const a = new Uint8Array(16);
    crypto.getRandomValues(a);
    return [...a].map((b) => b.toString(16).padStart(2, '0')).join('');
  };

  async function signJws(privateKey, claims) {
    const payload = b64urlJson(claims);
    const sig = await Keystore.sign(privateKey, `${JWS_HDR}.${payload}`);
    return `${JWS_HDR}.${payload}.${sig}`;
  }

  function b64urlParse(str) {
    const b = atob(str.replace(/-/g, '+').replace(/_/g, '/'));
    const bytes = new Uint8Array(b.length);
    for (let i = 0; i < b.length; i++) bytes[i] = b.charCodeAt(i);
    return JSON.parse(new TextDecoder().decode(bytes));
  }

  function decodeJws(jws) {
    try {
      const parts = jws.split('.');
      if (parts.length !== 3) return null;
      return JSON.parse(atob(parts[1].replace(/-/g, '+').replace(/_/g, '/')));
    } catch (e) { return null; }
  }

  function jwsExpired(jws, skewS) {
    const c = decodeJws(jws);
    if (!c || !c.exp) return true;
    return nowS() + (skewS || 60) >= c.exp;
  }

  // The opaque holder claim carried by a device/config cert (holder model).
  function certHolder(jws) {
    const c = decodeJws(jws);
    return c ? c.holder : null;
  }

  // Same-origin channel used to hand a device-authorization result from a
  // resumed /dialog/dialog.html?resume=device_auth page back to the dialog
  // window that started the flow (see primaryPopupFlow / handoffResume).
  const RESUME_CHANNEL = 'browserid:device_auth_resume';
  const RESUME_PATH = '/dialog/dialog.html?resume=device_auth';

  // Handle-identity claims (browserid-ng-xcy6) use a parallel pair: the
  // bridge's claim page hands back an ATTESTATION (no keys, no certs), so
  // the machinery is a simplified sibling of the device_auth one.
  const CLAIM_RESUME_CHANNEL = 'browserid:handle_claim_resume';
  const CLAIM_RESUME_PATH = '/dialog/dialog.html?resume=handle_claim';

  // OIDC (Google) claims (browserid-ng-qer8) reuse the same navigate-out/
  // resume shape, but the broker's /oidc/callback has already verified and
  // attached the identity server-side by the time the resume page loads — so
  // only an ok-or-error status crosses back, never an attestation.
  const OIDC_RESUME_CHANNEL = 'browserid:oidc_claim_resume';

  // The public key a device cert certifies, or null if the cert doesn't
  // declare one in a shape we can read. The claim is advisory (DNSSEC is the
  // trust root), so absence is normal for some IdPs.
  function certPublicKey(jws) {
    const c = decodeJws(jws);
    const pk = c && c['public-key'];
    return typeof pk === 'string' ? pk : null; // a typed key
  }

  // STRICT pairing, for the same-origin handoff: this cert must demonstrably
  // certify `pubX`. Fails closed on an unreadable key, because the handoff has
  // no other discriminator — accepting a cert we can't pair would let a
  // broadcast resolve EVERY dialog window waiting on this origin, and each
  // would then persist a cert that does not match its own key: a broken login
  // cached until the cert expires. Our device-model IdPs all publish the
  // claim, so an IdP that doesn't simply never gets the handoff route (it
  // keeps the postMessage one, which needs no pairing).
  function certKeyMatchesStrict(jws, pubX) {
    const x = certPublicKey(jws);
    return !!x && !!pubX && x === pubX;
  }

  // LENIENT pairing, for discarding a stale pending record: only a cert that
  // demonstrably certifies a DIFFERENT key proves the record is not ours. An
  // unreadable key must pass here — the pending record is the only way a
  // redirect-mode sign-in can finish, and rejecting it would strand every IdP
  // that omits the advisory claim.
  function certKeyConflicts(jws, pubX) {
    const x = certPublicKey(jws);
    return !!x && !!pubX && x !== pubX;
  }

  // This browser's stable holder (holder-authorization model): one per browser,
  // reused across every identity. It is a non-secret opaque string, so it lives
  // in localStorage (not the keystore, which is for non-extractable keys), keyed
  // by the account's `browsers` prefix so a second account on this browser gets
  // its own holder. Returns null if it can't be determined (e.g. no session yet)
  // — issuance then falls back to a broker-assigned holder.
  async function browserHolder() {
    let prefix;
    try {
      const r = await apiCall(API.browserHolder, 'GET');
      prefix = r && r.prefix;
    } catch (e) { return null; }
    if (!prefix) return null;
    const key = 'browserid:holder:' + prefix;
    try {
      const cached = localStorage.getItem(key);
      // Only a holder inside this account's namespace is this browser's
      // holder. Anything else under the key is stale (an issuer-assigned
      // holder was once cached here) and the broker refuses it.
      if (cached && cached.startsWith(prefix + '.')) return cached;
      if (cached) localStorage.removeItem(key);
    } catch (e) { /* fall through */ }
    const holder = prefix + '.' + rndHex().slice(0, 10);
    try { localStorage.setItem(key, holder); } catch (e) { /* best-effort */ }
    return holder;
  }

  // --- device-cert keystore (IndexedDB device store) -----------------------

  // A stored, unexpired (device, config) cert pair for (issuer, email), or null.
  async function storedDevicePair(issuer, email) {
    const device = await Keystore.getDevice(issuer, email, 'device');
    const config = await Keystore.getDevice(issuer, email, 'config');
    if (!device || !config || !device.cert || !config.cert) return null;
    if (jwsExpired(device.cert) || jwsExpired(config.cert)) return null;
    return { device, config };
  }

  // Managed-identity disclosure (spec §4.7 UA duty) as an in-dialog consent
  // screen. NOT native confirm(): browsers block confirm() in popup/iframe
  // contexts and silently return false, which made every managed login fail
  // as "declined" without the user ever seeing a prompt.
  // An identity this wallet signed in is held by ANOTHER browserid account
  // (a split account, bean mojx). The wallet has one account; ask before
  // moving the identity into it (registry-api-v1 §4.1: the other account is
  // told, and can take it back).
  let takeoverPending = null;
  function askTakeover(identityEmail) {
    return new Promise((resolve) => {
      takeoverPending = { resolve };
      const e = screens.takeover.querySelector('.email-display');
      if (e) e.textContent = identityEmail;
      showScreen('takeover');
    });
  }

  // Identity proofs as the registry login (bean d26p): the registry's
  // add-a-device rule wants proofs of k of the account's identities. This
  // browser proves the one it just signed in with, learns the others as
  // masked hints, and proves any it already holds certs for — a held
  // identity is one the person signed in with here. Enough proofs earn the
  // login token; otherwise a screen names what is missing and the registry
  // login waits for another day (best-effort, like every registry step).
  let provePending = null;
  function maskOf(email) {
    const i = email.indexOf('@');
    return i > 0 ? email[0] + '***' + email.slice(i) : '***';
  }
  async function heldPairs() {
    const out = [];
    let all = [];
    try { all = await Keystore.allDevice(); } catch (e) { return out; }
    const byKey = {};
    for (const d of all) {
      if (!d || !d.email || !d.issuer) continue;
      const k = d.issuer + '|' + d.email.toLowerCase();
      byKey[k] = byKey[k] || { issuer: d.issuer, email: d.email.toLowerCase() };
      byKey[k][d.kind] = d;
    }
    for (const k of Object.keys(byKey)) {
      const e = byKey[k];
      if (e.device && e.config && e.device.cert && e.config.cert && !jwsExpired(e.device.cert) && !jwsExpired(e.config.cert)) {
        out.push({ issuer: e.issuer, email: e.email, pair: { device: e.device, config: e.config } });
      }
    }
    return out;
  }
  async function proveIdentities(account, currentEmail, currentPair, currentIssuer) {
    const brokerOrigin = window.location.origin;
    const post = async (path, body) => {
      const r = await fetch(path, { method: 'POST', credentials: 'same-origin',
        headers: { 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify(body) });
      return { ok: r.ok, data: await r.json().catch(() => ({})) };
    };
    const presentationFor = async (pair, issuer, email) => {
      const mintUrl = await WalletSigner.mintUrlFor(email, issuer);
      return buildPresentation(pair, issuer, mintUrl, email, brokerOrigin, /* noRegister */ true);
    };
    const presentations = [await presentationFor(currentPair, currentIssuer, currentEmail)];
    const h = await post('/wsapi/registry_login_hints', { account, presentations });
    if (!h.ok) throw new Error('this identity is not on the account');
    let proven = h.data.proven || [], hints = h.data.hints || [];
    const needed = h.data.needed || 1;
    const held = await heldPairs();
    // Prove every held identity that matches a hint, silently.
    for (const hint of hints) {
      if (proven.length >= needed) break;
      const m = held.find(x => maskOf(x.email) === hint && !proven.includes(x.email));
      if (!m) continue;
      try { presentations.push(await presentationFor(m.pair, m.issuer, m.email)); proven.push(m.email); }
      catch (e) { console.warn('proof for', m.email, 'failed:', e.message || e); }
    }
    if (proven.length < needed) {
      // Not enough from what this browser holds: the add-a-device step, as
      // part of the sign-in (Dan, 2026-09-15): approval from a signed-in
      // device or the password; a missing address is named as a hint.
      return await enrolStep(account, currentEmail, hints.filter(x => !proven.some(p => maskOf(p) === x)));
    }
    const t = await post('/wsapi/registry_login_proofs', { account, presentations, return_origin: window.location.origin });
    if (!(t.ok && t.data.login)) throw new Error('the registry refused the proofs');
    return t.data.login;
  }

  // A password reset waiting for more identity proofs (bean yz4y). Held
  // identities matching the hints are proven at once; what is missing shows
  // on the prove screen, and the attempt stays in `state.recovery` so that
  // signing in with one of those identities here finishes it.
  async function continueRecovery(recovery) {
    const brokerOrigin = window.location.origin;
    const post = async (path, body) => {
      const r = await fetch(path, { method: 'POST', credentials: 'same-origin',
        headers: { 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify(body) });
      return { ok: r.ok, data: await r.json().catch(() => ({})) };
    };
    let hints = recovery.hints || [], proven = recovery.proven || [];
    const held = await heldPairs();
    const presentations = [];
    for (const hint of hints) {
      const m = held.find(x => maskOf(x.email) === hint && !proven.includes(x.email));
      if (!m) continue;
      try {
        const mintUrl = await WalletSigner.mintUrlFor(m.email, m.issuer);
        presentations.push(await buildPresentation(m.pair, m.issuer, mintUrl, m.email, brokerOrigin, true));
      } catch (e) { console.warn('recovery proof for', m.email, 'failed:', e.message || e); }
    }
    if (presentations.length) {
      const r = await post('/wsapi/recovery_proofs', { id: recovery.id, presentations });
      if (r.ok && r.data.reset) { state.recovery = null; return true; }
      if (r.ok) { hints = r.data.hints || hints; proven = r.data.proven || proven; }
    }
    state.recovery = { id: recovery.id, hints, proven, pass: state.pendingCreatePass || null };
    await new Promise((resolve) => {
      provePending = { resolve };
      document.getElementById('prove-lead').textContent =
        'To finish resetting your password, also sign in with one of these addresses. Signing in with it here completes the reset.';
      const list = document.getElementById('prove-list');
      list.innerHTML = '';
      for (const hint of hints) {
        const row = document.createElement('div');
        row.className = 'consent-card';
        row.style.cssText = 'font-family:ui-monospace,Menlo,monospace;font-size:13px;margin:6px 0';
        row.textContent = hint;
        list.appendChild(row);
      }
      showScreen('proveIdentities');
    });
    showScreen('email');
    return false;
  }
  // The add-a-device step (registry-api-v1 §4.2, §5.2.8): resolves with a
  // login-page token, or rejects when the person cancels. An approval is
  // opened at once and polled; the password is the other way in.
  let enrolPending = null;
  function enrolStep(account, email, hints, opts) {
    return new Promise((resolve, reject) => {
      const post = async (path, body) => {
        const r = await fetch(path, { method: 'POST', credentials: 'same-origin',
          headers: { 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify(body) });
        return { ok: r.ok, status: r.status, data: await r.json().catch(() => ({})) };
      };
      let timer = null, approvalId = null, done = false, approvalUsed = false;
      const finish = (fn, v) => {
        if (done) return; done = true;
        if (timer) clearTimeout(timer);
        enrolPending = null;
        // Finished another way, or gave up: nothing stays waiting on the
        // account's other devices.
        if (approvalId && !approvalUsed) {
          fetch('/api/v1/approvals/' + encodeURIComponent(approvalId) + '/cancel', { method: 'POST', credentials: 'same-origin' }).catch(() => {});
        }
        fn(v);
      };
      enrolPending = {
        cancel: () => finish(reject, new Error('cancelled')),
        // "Not your account?": the registry client creates a new account
        // around the certs just proven (confirm_takeover).
        newAccount: () => { const err = new Error('new account'); err.newAccount = true; finish(reject, err); },
      };
      const e = screens.enrol.querySelector('.email-display');
      if (e) e.textContent = email;
      document.getElementById('enrol-code').textContent = '···-···';
      document.getElementById('enrol-error').textContent = '';
      document.getElementById('enrol-password').value = '';
      // Lead with the code (Dan, 2026-09-15); the password waits behind a
      // link. Missing addresses are not named here: the login page's own
      // proofs method covers native wallets, and a line about it in the
      // dialog is noise the person cannot act on.
      document.getElementById('enrol-password-form').hidden = true;
      // An account with no password has no "other way" here.
      document.getElementById('enrol-other').parentElement.hidden = !!(opts && opts.noPassword);
      // Offered where a reset can start from a proof already made (the
      // mailbox path); elsewhere the reset is the code lane's.
      document.getElementById('enrol-forgot-row').hidden = !(opts && opts.reset);
      enrolPending.reset = () => { const err = new Error('reset'); err.reset = true; finish(reject, err); };
      showScreen('enrol');
      // Approval by code.
      const poll = async () => {
        if (done || !approvalId) return;
        try {
          const r = await fetch('/api/v1/approvals/' + encodeURIComponent(approvalId), { credentials: 'same-origin', headers: { accept: 'application/json' } });
          const j = await r.json().catch(() => ({}));
          if (j.status === 'approved' && j.login) { approvalUsed = true; return finish(resolve, j.login); }
          if (j.status === 'denied') { document.getElementById('enrol-wait').textContent = 'That device said no.'; return; }
          if (j.status === 'expired') { document.getElementById('enrol-wait').textContent = 'That code expired. Cancel and sign in again.'; return; }
        } catch (err) { /* keep polling */ }
        timer = setTimeout(poll, 2000);
      };
      post('/api/v1/approvals', { account }).then((r) => {
        if (done) return;
        if (r.ok && r.data.id && r.data.code) {
          approvalId = r.data.id;
          document.getElementById('enrol-code').textContent = r.data.code;
          poll();
        } else {
          document.getElementById('enrol-wait').textContent = 'Approval by code is not available right now.';
        }
      });
      // The password.
      enrolPending.password = async (password) => {
        document.getElementById('enrol-error').textContent = '';
        const r = await post('/wsapi/registry_login', { account, password, return_origin: window.location.origin });
        if (r.ok && r.data.login) return finish(resolve, r.data.login);
        document.getElementById('enrol-error').textContent = r.status === 429 ? 'Too many attempts. Try again later.' : "That didn't work. Check the password and try again.";
      };
    });
  }

  // After certs land for `email`: if a reset is waiting on it, finish.
  async function maybeFinishRecovery(issuer, email, pair) {
    const rec = state.recovery;
    if (!rec || !(rec.hints || []).includes(maskOf(email))) return;
    try {
      const mintUrl = await WalletSigner.mintUrlFor(email, issuer);
      const presentation = await buildPresentation(pair, issuer, mintUrl, email, window.location.origin, true);
      const r = await fetch('/wsapi/recovery_proofs', { method: 'POST', credentials: 'same-origin',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ id: rec.id, presentations: [presentation] }) });
      const data = await r.json().catch(() => ({}));
      if (r.ok && data.reset) {
        state.recovery = null;
        if (rec.pass) state.typedPassword = rec.pass;
        showScreen('loading', 'Password reset. Finishing sign-in...');
      } else if (r.ok) {
        state.recovery = { ...rec, hints: data.hints || rec.hints, proven: data.proven || rec.proven };
      }
    } catch (e) { console.warn('recovery continuation failed:', e.message || e); }
  }

  let managedConsentPending = null;
  function managedDisclosure(issuer, email) {
    return new Promise((resolve, reject) => {
      managedConsentPending = { resolve, reject };
      const e = screens.managedConsent.querySelector('.email-display');
      if (e) e.textContent = email;
      const i = screens.managedConsent.querySelector('.managed-issuer');
      if (i) i.textContent = issuer;
      showScreen('managedConsent');
    });
  }

  async function storeDevicePair(issuer, email, keys, certs) {
    // Certs marked `managed: true` need the person told what that means —
    // once per identity, re-shown if the marker (re)appears after an
    // unmanaged period. Shown at finishSignIn, AFTER the issuer's popup is
    // released (it used to fire right here, behind a popup still held open
    // for a holder re-issue, and looked like a hang — Dan, 2026-09-15). A
    // declined disclosure drops the pair again, so nothing managed is kept
    // unacknowledged.
    const dc = decodeJws(certs.device_cert);
    if (dc && dc.managed === true) {
      const ackKey = 'browserid:managed-ack:' + email;
      let acked = null;
      try { acked = localStorage.getItem(ackKey); } catch (e) { }
      if (!acked) state.pendingManaged = { issuer, email, ackKey };
    }
    await Keystore.putDevice(issuer, email, 'device', {
      publicKeyX: keys.device.publicKeyX, privateKey: keys.device.privateKey, cert: certs.device_cert
    });
    await Keystore.putDevice(issuer, email, 'config', {
      publicKeyX: keys.config.publicKeyX, privateKey: keys.config.privateKey, cert: certs.config_cert
    });
    await maybeFinishRecovery(issuer, email, {
      device: { cert: certs.device_cert, privateKey: keys.device.privateKey },
      config: { cert: certs.config_cert, privateKey: keys.config.privateKey },
    });
  }

  // Issue a fresh device+config pair for a session-owned email (the device
  // model's replacement for the classic /wsapi/cert_key).
  async function issueDevicePair(email) {
    const keys = { device: await Keystore.generate(), config: await Keystore.generate() };
    const holder = await browserHolder();
    const body = {
      email,
      device_pubkey: keys.device.publicKeyX,
      config_pubkey: keys.config.publicKeyX,
      // The broker is this wallet's registry too (fallback-idp-api-v1
      // §3.3): a login token rides along when this session's proof meets
      // the account's add-a-device rule, so a bridged sign-in with no
      // password enrols this browser's login key without the login page.
      want_login: true
    };
    if (holder) body.holder = holder;
    const certs = await apiCall(API.deviceIssue, 'POST', body);
    if (!certs.device_cert || !certs.config_cert) {
      throw new Error(certs.reason || 'device issuance failed');
    }
    if (certs.login) state.registryLoginToken = certs.login;
    await storeDevicePair(state.brokerDomain, email, keys, certs);
    // The account may have MOVED this device: the server silently redirects a
    // stale supplied holder to the move target. Follow it in the local cache
    // so future issuance asks for the right holder directly.
    const issuedHolder = certHolder(certs.device_cert);
    if (holder && issuedHolder && issuedHolder !== holder) {
      try {
        const r = await apiCall(API.browserHolder, 'GET');
        if (r && r.prefix && issuedHolder.startsWith(r.prefix + '.')) localStorage.setItem('browserid:holder:' + r.prefix, issuedHolder);
      } catch (e) { /* best-effort */ }
    }
    // No holder was known (first contact): the broker assigned one in the
    // account's browsers namespace — remember it under its prefix so every
    // later issuance on this browser reuses the SAME holder.
    if (!holder && issuedHolder && issuedHolder.includes('.')) {
      const p = issuedHolder.slice(0, issuedHolder.indexOf('.'));
      try { if (!localStorage.getItem('browserid:holder:' + p)) localStorage.setItem('browserid:holder:' + p, issuedHolder); } catch (e) { /* best-effort */ }
    }
    return storedDevicePair(state.brokerDomain, email);
  }

  // The registry step of a sign-in (Dan, 2026-09-15): a session on the
  // account this pair is attached to — by this browser's login key,
  // enrolled here if need be (the login page answered with the password the
  // user just typed, the login token the issuance earned, or identity
  // proofs) — the pair attached under it, and the issuer's cookie session
  // ADMITTED (bean 160l): bound to that key, which is the point from which
  // the account's address list is this browser's to see. A browser that
  // cannot be added to the account — the bar not met, or the registry
  // unreachable — does not sign in, and the certs it was just issued are
  // dropped so nothing unrecorded is left behind; the issuer session this
  // sign-in opened, and the remembered address list, go with them. Runs
  // from buildPresentation, before anything account-wide (parent links).
  async function ensureRegistryAdmission(pair, email, issuer) {
    await Registry.configure({
      pair: {
        deviceCert: pair.device.cert, devicePrivateKey: pair.device.privateKey,
        configCert: pair.config.cert, configPrivateKey: pair.config.privateKey
      },
      identity: email,
      password: state.typedPassword || null,
      loginToken: state.registryLoginToken || null,
      askTakeover: askTakeover,
      proveIdentities: (account) => proveIdentities(account, email, pair, issuer)
    });
    state.registryLoginToken = null;
    try {
      await Registry.ensure();
      await Registry.admitSession();
    } catch (e) {
      console.warn('registry session unavailable:', e.message || e);
      try { await Keystore.delDevice(issuer, email, 'device'); await Keystore.delDevice(issuer, email, 'config'); } catch (x) { /* best-effort */ }
      try { await apiCall('/wsapi/logout', 'POST', {}); } catch (x) { /* best-effort */ }
      try { localStorage.removeItem(REMEMBERED_KEY); } catch (x) { }
      showScreen('loading');
      const cancelled = /cancelled/i.test(String(e.message || e));
      throw new Error(cancelled
        ? 'This browser was not added to your account, so the sign-in was cancelled.'
        : 'This browser could not be added to your browserid account (' + (e.message || e) + '). Try again.');
    }
  }

  // Mint + warrant + assertion → the 4-object presentation for `audience`
  // (the RP's origin, or the broker's own origin for the session join).
  async function buildPresentation(pair, issuer, mintUrl, email, audience, noRegister) {
    audience = audience || state.origin;

    // The opaque broker-assigned holder this device acts as, read from the
    // device cert (holder-authorization model). The mint copies it into the
    // access cert; the login warrant grants the holder's whole namespace
    // (`<prefix>.*`) so a login reuses across the user's browsers.
    const holder = certHolder(pair.device.cert);
    const loginMatcher = (holder && holder.includes('.'))
      ? holder.slice(0, holder.indexOf('.')) + '.*'
      : holder;

    // 1. Fresh access key + device-signed access request → IdP mint.
    const access = await Keystore.generate();
    const accessRequestClaims = {
      typ: 'browserid-access-request-v1',
      iat: nowS(),
      exp: nowS() + 600,
      jti: rndHex(),
      domain: issuer,
      identity: email,
      holder: holder,
      'access-key': access.publicKeyX
    };
    // Managed identities ONLY (spec §4.2/§4.7): a marked device cert may name
    // the audience so the IdP can scope the cert (per-audience posture).
    // Unmanaged mints MUST stay audience-free — the mint is RP-blind for
    // consumers, enforced here, by the user's own agent.
    const deviceClaims = decodeJws(pair.device.cert);
    if (deviceClaims && deviceClaims.managed === true) {
      accessRequestClaims.audience = audience;
    }
    const accessRequest = await signJws(pair.device.privateKey, accessRequestClaims);
    const minted = await postJson(mintUrl, {
      device_cert: pair.device.cert,
      access_request: accessRequest
    });
    if (!minted.access_cert) throw new Error(minted.reason || 'mint failed');
    // Mismatch rule (spec §4.7): an issuer constraining an UNMARKED identity
    // is inconsistent — surface it; the UA treats the identity as managed.
    if (minted.access_cert && (!deviceClaims || deviceClaims.managed !== true)) {
      const mc = decodeJws(minted.access_cert);
      if (mc && mc.constraints) {
        console.warn('browserid: issuer stamped constraints on an unmarked identity (' +
          email + ' @ ' + issuer + ') — treating as managed');
        try { localStorage.removeItem('browserid:managed-ack:' + email); } catch (e) { }
      }
    }

    // 2. Login warrant, signed by the CONFIG key: (identity, holder-matcher) → audience.
    // Registered with the hosted broker (best-effort) so it shows up — and is
    // revocable — on the account page's "Authorized sites", per the model
    // ("signed once, stored, reused device-agnostically"). A status ref is
    // allocated FIRST so the registered warrant is status-revocable; repeat
    // logins upsert to the same row. `noRegister` is set only by the internal
    // session-join presentation (not a site grant) — an RP hosted on the
    // broker's own origin (e.g. /broker-demo) still registers.
    let statusRef = null;
    let registry = false;
    const registerable = !noRegister;
    // ig9p phase 1: warrants for the BROKER's own audience (the session-join
    // presentation, or an RP hosted on this origin) carry the `registry`
    // scope — the registry API token exchange requires it, and the cookie
    // lane will require it too once the migration window closes.
    const warrantScopes = (audience === window.location.origin)
      ? ['login', 'registry'] : ['login'];
    if (registerable) {
      // Wallet-role registry calls ride the standard /api/v1 session lane
      // (registry-api-v1 §4.2, §4.5) — the same surface a native wallet
      // uses. The registry step is PART of the sign-in: see
      // ensureRegistryAdmission.
      await ensureRegistryAdmission(pair, email, issuer);
      registry = true;
      if (registry) {
        try {
          const alloc = await Registry.call('POST', '/api/v1/warrants/allocate_status', {
            grantee: email, audience, scopes: warrantScopes
          });
          if (alloc && alloc.uri) statusRef = { uri: alloc.uri, idx: alloc.idx };
        } catch (e) { console.warn('warrant status allocation failed:', e.message || e); }
      }
    }
    const warrantClaims = {
      typ: 'browserid-warrant-v1',
      iat: nowS(),
      exp: nowS() + 90 * 86400,
      grantor: email,
      grantee: email,
      holder: loginMatcher,
      audience,
      scopes: warrantScopes
    };
    if (statusRef) warrantClaims.status = statusRef;
    const warrant = await signJws(pair.config.privateKey, warrantClaims);
    if (registerable && statusRef) {
      try {
        await Registry.call('POST', '/api/v1/warrants/register', {
          warrant, config_cert: pair.config.cert
        });
      } catch (e) { console.warn('warrant registration failed:', e.message || e); }
    }

    // 3. Assertion for the RP's audience, signed by the fresh access key.
    const assertion = await signJws(access.privateKey, { iat: nowS(), exp: nowS() + 300, aud: audience });

    // Self-healing registry (fire-and-forget): re-register this device's
    // pair over the token lane so the account view converges to reality on
    // EVERY login — a row removed or swept server-side while the device kept
    // valid certs comes back on next use. devices/register is verified and
    // idempotent, so this can't resurrect a revoked cert, and a pending
    // holder move refuses (409) instead of resurrecting the old row.
    // Registration is the session itself: Registry.ensure() attached this
    // pair (idempotent on pubkey) or found it recorded.
    if (registerable) keystoreHygiene();

    return `${minted.access_cert}~${assertion}~${warrant}~${pair.config.cert}`;
  }

  // Keystore hygiene, remote pass (y9vr), over the token lane: diff the
  // local pairs against the registry + current proof classes, at most once
  // a day — the sign-in path must not grow a fetch on every open.
  function keystoreHygiene() {
    try {
      if (!state.proofs) return; // proofs unseen this session — next time
      const last = Number(localStorage.getItem('browserid:keystore_health_ts') || 0);
      if (Date.now() - last > 24 * 3600 * 1000) {
        Registry.call('GET', '/api/v1/certs')
          .then(dc => Keystore.healthRemote(dc.certs || [], state.proofs || [], location.host))
          .then(() => localStorage.setItem('browserid:keystore_health_ts', String(Date.now())))
          .catch(() => { /* hygiene only */ });
      }
    } catch (e) { /* hygiene only */ }
  }

  // Normalize the RP's acceptedFallbacks argument (spec §8.1): null/absent →
  // null (default policy applies); otherwise an array of lowercased issuer
  // domains (an explicit empty array means "primaries only").
  function normalizeAcceptedFallbacks(v) {
    if (v == null) return null;
    if (!Array.isArray(v)) v = [v];
    return v.map(s => String(s).trim().toLowerCase()).filter(Boolean);
  }

  // Whether this broker's own fallback (its `domain`) is acceptable to the RP.
  // Default (no argument) = {this broker}, so email sign-in works as today; an
  // explicit list must name this broker's domain, else the RP declined it.
  // Enforcement is still the RP's verifier (spec §6.1); this is fail-fast UX.
  function brokerFallbackAccepted() {
    if (!state.acceptedFallbacks) return true; // default {this broker}
    const dom = (state.brokerDomain || location.hostname).toLowerCase();
    return state.acceptedFallbacks.indexOf(dom) !== -1;
  }

  // Check email address info (type, state, primary IdP URLs)
  async function checkEmail(email) {
    // A lookup failure must NOT be silently treated as "new user" — doing so routed
    // existing/primary emails into the create-account flow and produced a confusing
    // "email already exists" 409. Surface the error so the caller can show it and let
    // the user retry. A genuinely-new email still returns 200 with state:"unknown".
    const response = await fetch(`${API.addressInfo}?email=${encodeURIComponent(email)}`);
    if (!response.ok) {
      throw new Error(`couldn't look up this email (${response.status}) — please try again`);
    }
    return await response.json();
  }

  // Store logged-in state in localStorage for communication_iframe
  // This mirrors what BrowserID.Storage.site.set does
  function storeLoggedInState(origin, email) {
    try {
      const siteInfo = JSON.parse(localStorage.getItem('siteInfo') || '{}');
      siteInfo[origin] = siteInfo[origin] || {};
      siteInfo[origin].logged_in = email;
      siteInfo[origin].email = email;
      localStorage.setItem('siteInfo', JSON.stringify(siteInfo));
    } catch (e) {
      console.warn('Failed to store logged-in state:', e);
    }
  }

  // Handle email chosen - the original state machine, on device certs.
  // Subordinate-identity substitution (mingo-cm8z). A derived identity (e.g. a
  // minted <handle>@issuer) cannot authenticate to its OWN issuer — the issuer
  // mints it but requires a fresh proof of the controlling parent. So when logging
  // INTO the issuer, we authenticate the parent and deliver ITS presentation
  // instead. For every OTHER relying party the subordinate is a first-class
  // identity (returns null → proceed normally, revealing nothing about the parent).
  // Parent proof for a DERIVED identity's issuer (mingo-cm8z, bean 4d80). A
  // site-minted handle is backed by one of the account's own identities; its
  // issuer will only sign the handle's device certs for a browser that has
  // proven the parent. Instead of sending the user off to sign in to the
  // issuer by hand (a dead end when that site's session has lapsed), the
  // dialog proves the parent ITSELF — it is on the same account — with a
  // presentation for the issuer's origin, handed along in the device-
  // authorize hop. Null when the identity is not derived, the parent cannot
  // be presented from here, or there is no broker session to ask.
  async function parentProofFor(email, idpOrigin) {
    try {
      const pj = await apiCall('/wsapi/parent_of?email=' + encodeURIComponent(email));
      const parent = pj && pj.parent_email;
      if (!parent || parent.toLowerCase() === email.toLowerCase()) return null;
      let pair = await WalletSigner.devicePairFor(parent);
      let issuer = pair && pair.issuer;
      if (!pair) {
        // No local pair: a broker-rooted parent the session owns can be
        // issued one here; a primary-rooted parent needs its own hop first.
        const ai = await checkEmail(parent);
        if (ai.type === 'primary') return null;
        pair = await issueDevicePair(parent);
        issuer = state.brokerDomain;
        if (!pair) return null;
      }
      const mintUrl = await WalletSigner.mintUrlFor(parent, issuer);
      return await buildPresentation(pair, issuer, mintUrl, parent, idpOrigin, /* noRegister */ true);
    } catch (e) {
      console.warn('browserid: parent proof unavailable:', (e && e.message) || e);
      return null;
    }
  }

  // Record a derived identity's parent, as told by the identity's OWN issuer
  // site (mingo-cm8z, bean 4d80): the site directed a sign-in for the handle
  // and named the parent it just authenticated. Honoured only when the
  // requesting page IS the identity's domain (the issuer asking about its own
  // identity — no oracle for anyone else), only for the directed identity,
  // and only once the issuer has actually issued and the broker session owns
  // both identities (the broker enforces the last part).
  // The issuer's page had no session for this identity and closed itself
  // (reason `not_signed_in`). Say so without naming who owns it, and send the
  // person back to the chooser: signing in as the identity that backs it
  // lets the issuer's own site set this one up afterwards.
  // The issuer's page had no session for this identity and closed itself
  // (reason `not_signed_in`). That is the requesting site's failure to
  // explain — it knows how its identities get set up — so hand it back as
  // an error result rather than a wallet screen. Anything else is shown here.
  function primaryHopFailed(email, reason) {
    if (String(reason) === 'not_signed_in') {
      sendResponse({ error: 'issuer_not_signed_in', identity: email, issuer: email.split('@')[1] || null });
      return;
    }
    showError('Sign-in with your email provider failed: ' + reason);
  }

  async function recordParentHint(email) {
    if (!state.parentHint || !state.provisionEmail) return;
    if (String(state.provisionEmail).toLowerCase() !== String(email).toLowerCase()) return;
    if (state.parentHint === String(email).toLowerCase()) return;
    let rpHost = null;
    try { rpHost = new URL(state.origin).hostname.toLowerCase(); } catch (e) { return; }
    if ((email.split('@')[1] || '').toLowerCase() !== rpHost) return;
    try {
      await apiCall('/wsapi/set_parent', 'POST', { email, parent_email: state.parentHint });
    } catch (e) { console.warn('browserid: parent link not recorded:', (e && e.message) || e); }
  }

  async function maybeSubstituteParent(email) {
    if (state.provisionEmail) return null;
    let rpHost = null;
    try { rpHost = new URL(state.origin).hostname.toLowerCase(); } catch (e) { return null; }
    const emailDomain = (email.split('@')[1] || '').toLowerCase();
    if (!rpHost || emailDomain !== rpHost) return null;
    try {
      const pj = await apiCall(`/wsapi/parent_of?email=${encodeURIComponent(email)}`);
      return (pj && pj.parent_email) ? pj.parent_email : null;
    } catch (e) {
      // Not subordinate, not our email, or not signed in → no substitution.
      return null;
    }
  }

  // Signed-in check for the set-password shortcut: the current session must
  // own the selected address, else /wsapi/set_password would set a password on
  // the WRONG account (it acts on the session's account, not the email's).
  async function sessionOwnsEmail(email) {
    try {
      const ctx = await apiCall(API.sessionContext);
      if (!ctx.authenticated) return false;
      const want = email.toLowerCase();
      // An identity session owns what it proved; the roster is only an
      // admitted session's to read (bean 160l).
      if ((ctx.proved_emails || []).some(e => e.toLowerCase() === want)) return true;
      if (!ctx.admitted) return false;
      const resp = await apiCall(API.listEmails);
      return (resp.emails || []).some(e => e.toLowerCase() === want);
    } catch (e) {
      return false;
    }
  }

  /// A password-less account signing in with a broker-verified email. When a
  /// session already owns the address it proves control by itself — set the
  /// password in-session, no mailed code (browserid-ng-iudv). Otherwise the
  /// unified sign-in code screen sets it (8gqm: the one code-mailing lane).
  ///
  /// A browser that already holds certs for the address was added to the
  /// account once (a mailed code is a whole sign-up, bean zjyw): it signs in
  /// on those, as a bridged address does, and is not asked for a password
  /// the account never had (browserid-ng-eepj).
  async function handleNoPasswordTransition(email) {
    state.email = email;
    document.querySelectorAll('.email-display').forEach(el => el.textContent = email);
    if (await sessionOwnsEmail(email)) {
      const issuer = state.brokerDomain || location.hostname;
      if (await storedDevicePair(issuer, email)) return await completeSignIn(email);
      showScreen('setPassword');
      return;
    }
    state.resetUnderProof = false;
    showSigninCodeScreen();
  }

  async function handleEmailChosen(email, _substituted) {
    showScreen('loading');
    // A fresh flow invalidates any parked claim step-up (kts0).
    state.pendingClaimAfterAuth = null;
    const pwHint = document.getElementById('password-hint');
    if (pwHint) pwHint.hidden = true;

    try {
      // 0. Subordinate-identity substitution (mingo-cm8z) — see maybeSubstituteParent.
      if (!_substituted) {
        const parent = await maybeSubstituteParent(email);
        if (parent) return await handleEmailChosen(parent, true);
      }

      state.email = email;
      document.querySelectorAll('.email-display').forEach(el => el.textContent = email);

      // 1. Discovery: which IdP roots this email. Routing below branches on
      // DOMAIN facts (type, proof) — the account-level `state` is present
      // only when OUR session owns the address (the server withholds it from
      // everyone else, audit M7), so a cold flow reveals nothing about
      // whether an account exists.
      const addressInfo = await checkEmail(email);

      if (addressInfo.type === 'primary') {
        // Primary email — its own IdP issues the device certs. A session-
        // owned record that has drifted secondary re-routes to the broker's
        // password/reset flows instead.
        if (addressInfo.state === 'transition_to_secondary') {
          showPasswordScreen();
          return;
        }
        if (addressInfo.state === 'transition_no_password') {
          return await handleNoPasswordTransition(email);
        }
        if (addressInfo.state === 'transition_to_primary' && addressInfo.device_auth) {
          // Was secondary, now primary — explain the hand-off to the IdP.
          const domain = email.split('@')[1];
          document.querySelectorAll('.idp-name').forEach(el => el.textContent = domain);
          state.pendingAddressInfo = addressInfo;
          showScreen('primaryTransition');
          return;
        }
        return await handlePrimaryIdP(email, addressInfo);
      }

      // Everything below is secondary — this broker acts as the fallback IdP.
      // Fail fast if the RP didn't list this broker in acceptedFallbacks
      // (spec §8.1), rather than issuing and getting rejected at the RP.
      if (!brokerFallbackAccepted()) {
        const dom = state.brokerDomain || location.hostname;
        const alt = (state.acceptedFallbacks || []).filter(f => f && f !== dom);
        showError('This site doesn’t accept email sign-in via ' + dom + '.' +
          (alt.length ? ' It accepts: ' + alt.join(', ') + '.'
                      : ' Use an email whose domain is its own identity provider.'));
        return;
      }

      // Unprovable domain (no mail, not a handle) — a domain fact, so
      // refusing here leaks nothing.
      if (addressInfo.proof === 'none') {
        showError(email.split('@')[1] + ' can’t receive email and isn’t a ' +
          'Bluesky handle, so this address can’t be verified.');
        return;
      }

      // Bridge-provable domain (Google-hosted mailbox qer8, or an atproto
      // handle xcy6): prove-first, unconditionally. The bridge may reuse a
      // live Google/Bluesky session (one tap); existence, record linking and
      // any password step-up are resolved server-side AFTER the proof
      // (kts0), where distinguishing them leaks nothing. A stored device
      // pair on this browser (evidence of a past sign-in here) skips
      // straight to sign-in.
      if (addressInfo.proof === 'oidc' || addressInfo.proof === 'atproto') {
        const issuer = state.brokerDomain || location.hostname;
        if (await storedDevicePair(issuer, email)) {
          return await completeSignIn(email);
        }
        return addressInfo.proof === 'oidc'
          ? await handleOidcClaim(email, addressInfo)
          : await handleAtprotoClaim(email, addressInfo);
      }

      // Plain-mailbox domain (proof smtp). When our session owns the address
      // the server disclosed its state — route precisely.
      if (addressInfo.state === 'transition_no_password') {
        // Account without a password — prove control via code, then set one.
        return await handleNoPasswordTransition(email);
      }
      if (addressInfo.state === 'unverified') {
        // Marked for re-verification (kgb9: a password reset unverifies the
        // account's sibling SMTP addresses): fresh SMTP challenge, completed
        // through the add-email flow (verify → mint under the chokepoint).
        // `state` present ⇒ this session owns the address, so stage directly.
        await apiCall(API.stageEmail, 'POST', { email });
        state.newEmail = email;
        showScreen('addEmailVerify');
        return;
      }
      if (addressInfo.state === 'transition_to_secondary') {
        // Was primary, now secondary — need the account password.
        showPasswordScreen();
        return;
      }
      if (addressInfo.state === 'known') {
        // Session-owned, verified — complete via the session (issue if needed).
        return await completeSignIn(email);
      }

      // Cold: the server will not say whether this account exists, so ask
      // for a password either way (enumeration-safe optimistic screen). The
      // "email me a code" hatch covers new users and password-less accounts.
      // Code first (bean zjyw): a new person gets what they expect, and
      // "I have a password" is one link away. Password first only where
      // this browser has signed in to the address with one before.
      if (passwordUsedHere(email)) showPasswordScreen({ optimistic: true });
      else await startMailboxCode(email);

    } catch (e) {
      showError('Failed to sign in: ' + e.message);
    }
  }

  // --- primary IdP: device-authorization popup ------------------------------

  // Opens the IdP's device-authorization page and resolves with
  // {device_cert, config_cert} once it posts them back. The pubkeys ride the
  // URL fragment (public values; never reach server logs); the response comes
  // via postMessage with our origin as the target.
  //
  // `hold` (cold logins): ask the IdP page to STAY OPEN after posting the
  // certs, so that — once the broker session join reveals the account's
  // canonical `browsers` prefix — the SAME user gesture can re-sign the same
  // keys under the corrected holder (browserid-ng-rrve: a cold-issued holder
  // otherwise orphans a duplicate namespace). The resolved object then also
  // carries `reissue(holder)` and `done()`; an IdP that predates hold support
  // just closes itself, and `reissue` rejects immediately (non-fatal).
  function primaryPopupFlow(email, deviceAuthUrl, keys, holder, hold, parentProof) {
    return new Promise((resolve, reject) => {
      const idpOrigin = new URL(deviceAuthUrl).origin;
      const url = deviceAuthUrl +
        '#email=' + encodeURIComponent(email) +
        '&device_pubkey=' + encodeURIComponent(keys.device.publicKeyX) +
        '&config_pubkey=' + encodeURIComponent(keys.config.publicKeyX) +
        (holder ? '&holder=' + encodeURIComponent(holder) : '') +
        (hold ? '&hold=1' : '') +
        (parentProof ? '&parent_presentation=' + encodeURIComponent(parentProof) : '') +
        '&return_origin=' + encodeURIComponent(window.location.origin);

      const popup = window.open(url, 'browserid_device_auth', 'width=600,height=700');
      if (!popup) {
        reject({ popupBlocked: true });
        return;
      }
      showScreen('loading', 'Authenticating with your email provider...');

      const TIMEOUT_MS = 3 * 60 * 1000;
      let timeoutId = null;
      let pollId = null;
      let chan = null;
      // Set when the IdP page tells us it is about to run a top-level OAuth
      // redirect for OUR device key: a subsequent `popup.closed` is then COOP
      // severing the handle, not the user cancelling.
      let expectingHandoff = false;

      // Stop waiting on the IdP popup, but KEEP the resume channel: on the
      // handoff path that channel is our only way back to the popup, and the
      // holder re-issue still needs it after this promise settles.
      function timersOff() {
        clearTimeout(timeoutId);
        clearInterval(pollId);
        window.removeEventListener('message', onMessage);
      }
      function cleanup() {
        timersOff();
        if (chan) { try { chan.close(); } catch (e) { /* already closed */ } chan = null; }
      }

      function reissue(newHolder) {
        return new Promise((res, rej) => {
          if (popup.closed) { rej(new Error('the provider window is gone')); return; }
          let tid = null;
          function onMsg(ev) {
            if (ev.origin !== idpOrigin) return;
            const d = ev.data;
            if (!d || typeof d !== 'object') return;
            if (d.type === 'browserid:device_certs') {
              clearTimeout(tid);
              window.removeEventListener('message', onMsg);
              try { popup.close(); } catch (e) { /* already closed */ }
              if (d.device_cert && d.config_cert) res({ device_cert: d.device_cert, config_cert: d.config_cert });
              else rej(new Error('identity provider returned no certificates'));
            } else if (d.type === 'browserid:device_error') {
              clearTimeout(tid);
              window.removeEventListener('message', onMsg);
              try { popup.close(); } catch (e) { /* already closed */ }
              rej(new Error(d.reason || 'identity provider refused'));
            }
          }
          window.addEventListener('message', onMsg);
          popup.postMessage({ type: 'browserid:reissue', holder: newHolder }, idpOrigin);
          tid = setTimeout(() => {
            window.removeEventListener('message', onMsg);
            try { popup.close(); } catch (e) { /* already closed */ }
            rej(new Error('holder re-issue timed out'));
          }, 20 * 1000);
        });
      }

      function release() {
        try { popup.postMessage({ type: 'browserid:done' }, idpOrigin); } catch (e) { /* gone */ }
        try { popup.close(); } catch (e) { /* already closed */ }
      }

      function onMessage(ev) {
        if (ev.origin !== idpOrigin) return;
        const d = ev.data;
        if (!d || typeof d !== 'object') return;
        if (d.type === 'browserid:device_auth_pending') {
          if (d.device_pubkey && d.device_pubkey === keys.device.publicKeyX) expectingHandoff = true;
          return;
        }
        if (d.type === 'browserid:device_certs') {
          cleanup();
          if (!d.device_cert || !d.config_cert) {
            try { popup.close(); } catch (e) { /* already closed */ }
            reject(new Error('identity provider returned no certificates'));
            return;
          }
          if (hold) {
            // Popup stays open for one optional re-issue; the caller MUST end
            // with reissue() or done().
            resolve({ device_cert: d.device_cert, config_cert: d.config_cert, reissue, done: release });
          } else {
            try { popup.close(); } catch (e) { /* already closed */ }
            resolve({ device_cert: d.device_cert, config_cert: d.config_cert });
          }
        } else if (d.type === 'browserid:device_error') {
          cleanup();
          try { popup.close(); } catch (e) { /* already closed */ }
          reject(new Error(d.reason || 'identity provider refused'));
        }
      }
      window.addEventListener('message', onMessage);

      // Second handback route, for a primary whose device-authorization page
      // must run a top-level OAuth redirect (atproto's bsky-handle IdP). That
      // navigation takes the popup cross-origin and the PDS's COOP severs its
      // `window.opener`, so it can never postMessage us. It instead sends the
      // popup it still owns to OUR /dialog/dialog.html?resume=device_auth with
      // the certs in the fragment. That page is same-origin with us, and THIS
      // window is still the one holding the non-extractable keys and the RP
      // relationship — so it just hands the result over and closes, and we
      // resolve on exactly the path the postMessage handback takes.
      //
      // That popup is now OUR resume page, which means hold mode still has a
      // window to talk to — just a different one. So this path ALSO resolves
      // with `reissue`/`done`: `reissue` tells the resume page to navigate
      // ITSELF back to the provider with the holder pinned. A same-tab
      // navigation of a window we own needs no user gesture, so unlike
      // re-opening a popup it cannot be blocked (browserid-ng-i8a2).
      let lastNonce = null;        // the resume page we last acknowledged
      let awaitingReissue = null;  // set while that page is off re-issuing
      function ackResume(nonce) {
        // `hold` asks the page to stay put until we say done — we don't know
        // yet whether a re-issue is needed (the broker join hasn't run).
        try { chan.postMessage({ type: 'browserid:device_auth_resume_ack', nonce, hold: true }); } catch (e) { /* closed */ }
      }
      function resumeReissue(newHolder) {
        return new Promise((res, rej) => {
          if (!chan || !lastNonce) { rej(new Error('the provider window is gone')); return; }
          if (!deviceAuthUrl) { rej(new Error('no device-authorization URL')); return; }
          // Same shape as the redirect lane's hop: the provider posts the certs
          // back to our resume page, which hands them over on this channel.
          const url = deviceAuthUrl +
            '#email=' + encodeURIComponent(email) +
            '&device_pubkey=' + encodeURIComponent(keys.device.publicKeyX) +
            '&config_pubkey=' + encodeURIComponent(keys.config.publicKeyX) +
            '&holder=' + encodeURIComponent(newHolder) +
            '&return_origin=' + encodeURIComponent(window.location.origin) +
            '&return_url=' + encodeURIComponent(window.location.origin + RESUME_PATH);
          const timer = setTimeout(() => {
            awaitingReissue = null;
            rej(new Error('holder re-issue timed out'));
          }, 45 * 1000);
          awaitingReissue = { res, rej, timer };
          try {
            chan.postMessage({ type: 'browserid:device_auth_reissue', nonce: lastNonce, url });
          } catch (e) {
            clearTimeout(timer);
            awaitingReissue = null;
            rej(new Error('the provider window is gone'));
          }
        });
      }
      function resumeRelease() {
        if (!chan) return;
        try { chan.postMessage({ type: 'browserid:device_auth_done', nonce: lastNonce }); } catch (e) { /* closed */ }
        try { chan.close(); } catch (e) { /* already closed */ }
        chan = null;
      }
      try { chan = new BroadcastChannel(RESUME_CHANNEL); } catch (e) { /* unsupported: postMessage only */ }
      if (chan) {
        chan.onmessage = (ev) => {
          const m = ev.data;
          if (!m || typeof m !== 'object' || m.type !== 'browserid:device_auth_resume') return;
          const d = m.payload;
          if (!d || typeof d !== 'object') return;
          // EVERY branch must pair before it acts. A broadcast reaches every
          // dialog window on this origin, so an unpaired one would resolve or
          // tear down a sign-in that has nothing to do with it — no attacker
          // needed, just two sign-ins in flight in one browser.
          if (d.type === 'browserid:device_certs') {
            if (!d.device_cert || !d.config_cert) return;
            if (!certKeyMatchesStrict(d.device_cert, keys.device.publicKeyX)) return;
            lastNonce = m.nonce;
            ackResume(m.nonce);
            const got = { device_cert: d.device_cert, config_cert: d.config_cert };
            // Second handback: the re-issue we asked for, under the new holder.
            if (awaitingReissue) {
              const w = awaitingReissue;
              awaitingReissue = null;
              clearTimeout(w.timer);
              w.res(got);
              return;
            }
            timersOff();
            resolve(Object.assign(got, { reissue: resumeReissue, done: resumeRelease }));
          } else if (d.type === 'browserid:device_error') {
            // A failure carries no cert, so the IdP echoes the device pubkey
            // it was given. No pubkey, or someone else's, is not our failure —
            // stay pending and let our own timeout speak.
            if (!d.device_pubkey || d.device_pubkey !== keys.device.publicKeyX) return;
            lastNonce = m.nonce;
            const err = new Error(d.reason || 'identity provider refused');
            if (awaitingReissue) {
              // The re-issue failed; the ORIGINAL certs are still good, so let
              // reconciliation fall back rather than failing the sign-in.
              const w = awaitingReissue;
              awaitingReissue = null;
              clearTimeout(w.timer);
              ackResume(m.nonce);
              w.rej(err);
              return;
            }
            timersOff();
            resumeRelease();
            reject(err);
          }
        };
      }

      timeoutId = setTimeout(() => {
        cleanup();
        try { popup.close(); } catch (e) { /* already closed */ }
        reject(new Error('sign-in with your email provider timed out'));
      }, TIMEOUT_MS);

      pollId = setInterval(() => {
        if (!popup.closed) return;
        clearInterval(pollId);
        pollId = null;
        if (expectingHandoff) return; // COOP made an OAuth-redirecting popup look closed; the handoff is coming
        // The close may have raced an announcement still in flight.
        setTimeout(() => {
          if (expectingHandoff) return;
          cleanup();
          reject(new Error('the sign-in window was closed'));
        }, 800);
      }, 500);
    });
  }

  // Cold-login browser-holder reconciliation (browserid-ng-rrve, i8a2). At cold
  // primary login there was no broker session, so the IdP self-assigned a
  // holder under a fresh prefix. The join either ADOPTED that prefix as the
  // account's `browsers` namespace (first-ever device — nothing to fix) or
  // could not (another device already owns `browsers`), in which case the certs
  // sit in an orphan namespace AND the join scheduled a move into `browsers`.
  // Now that the session exists, re-sign the SAME keys under the right holder,
  // in order of preference:
  //   1. the still-open hold-mode IdP popup, when the IdP supports it;
  //   2. the resume popup navigating ITSELF back to the provider (the OAuth
  //      case — no window.open, so nothing for a popup blocker to refuse);
  //   3. RE-OPENING the authorize popup with the holder pinned — plain
  //      passthrough every device-model IdP implements, but gesture-less and
  //      therefore blockable, which is why it is last.
  // (1) and (2) both arrive as `certs.reissue`. Then replace the stored pair
  // and re-join so the broker records the corrected cert. Best-effort: any
  // failure keeps the initial (working, if miscategorized) pair — the server's
  // pending move survives, so the next sign-in repairs it.
  async function reconcileBrowserHolder(email, domain, keys, certs, pair, mintUrl, deviceAuthUrl) {
    const release = () => { try { if (certs.done) certs.done(); } catch (e) { /* gone */ } };
    try {
      const issued = certHolder(pair.device.cert);
      const prefixOf = (h) => (h && h.includes('.') ? h.slice(0, h.indexOf('.')) : null);
      // Re-issue under the account's canonical browsers prefix when the
      // cold-issued holder landed outside it.
      const canonical = await browserHolder(); // session exists after the join
      if (!prefixOf(canonical) || !prefixOf(issued) || prefixOf(canonical) === prefixOf(issued)) {
        release();
        return pair;
      }
      const target = canonical;
      let fresh;
      try {
        if (!certs.reissue) throw new Error('no window left to re-issue through');
        fresh = await certs.reissue(target);
      } catch (holdErr) {
        // Last resort: a fresh authorize popup with the holder pinned. The user
        // just finished interacting with this flow, so an immediate re-open is
        // often allowed; when it is blocked we fall through to the catch below
        // and the server-side move repairs things on the next sign-in.
        if (!deviceAuthUrl) throw holdErr;
        // Let go of the window we were talking to first, so its channel
        // listener can't race the fresh flow's on the same certs.
        release();
        fresh = await primaryPopupFlow(email, deviceAuthUrl, keys, target);
      }
      const newPair = await finishPrimaryCerts(email, keys, fresh);
      await rejoinBroker(email, newPair, domain, mintUrl);
      await followHolderCache(certHolder(newPair.device.cert), prefixOf(issued));
      release();
      return newPair;
    } catch (e) {
      console.warn('browser-holder reconciliation failed (non-fatal):', e.message || e);
      release();
      return pair;
    }
  }

  // Classic dual-assertion dance, on device certs: a primary identity has no
  // broker password, so present a SECOND presentation for the BROKER's own
  // audience to join/create the account (mingo-1c6v). That is what makes the
  // chooser remember primary identities across dialogs. Best-effort — the RP
  // login must not fail because the broker session couldn't be established.
  async function ensureBrokerSession(email, pair, issuer, mintUrl) {
    try {
      if (state.emails.indexOf(email) !== -1) return; // already on the account
      const brokerPresentation = await buildPresentation(
        pair, issuer, mintUrl, email, window.location.origin, /* noRegister */ true);
      await apiCall('/wsapi/auth_with_presentation', 'POST', {
        presentation: brokerPresentation,
        ephemeral: false
      });
    } catch (e) {
      console.warn('broker session join failed (non-fatal):', e.message || e);
    }
  }

  async function finishPrimaryCerts(email, keys, certs) {
    // Shape-check what came back before storing (the RP re-verifies fully).
    const dc = decodeJws(certs.device_cert);
    const cc = decodeJws(certs.config_cert);
    const domain = email.split('@')[1];
    if (!dc || !cc || dc.iss !== domain || cc.iss !== domain) {
      throw new Error('identity provider returned certificates for the wrong issuer');
    }
    // Remember the issued holder as this browser's holder for its prefix. On a
    // COLD first sign-in there was no session, so browserHolder() couldn't fetch
    // the account prefix and the IdP self-assigned one; the broker adopts that
    // prefix as the account's `browsers` namespace on session join. Caching it
    // here makes every later issuance on this browser reuse the SAME holder
    // instead of minting a sibling under the adopted prefix.
    if (dc.holder && dc.holder.includes('.')) {
      const p = dc.holder.slice(0, dc.holder.indexOf('.'));
      try {
        if (!localStorage.getItem('browserid:holder:' + p)) {
          localStorage.setItem('browserid:holder:' + p, dc.holder);
        }
      } catch (e) { /* best-effort */ }
    }
    await storeDevicePair(domain, email, keys, certs);
    return storedDevicePair(domain, email);
  }

  // Re-present to the broker so it records the CURRENT cert for this holder
  // (the registry upserts on pubkey), which is what completes a pending move
  // server-side and drops the old holder's rows. Best-effort: the sign-in
  // itself already succeeded.
  async function rejoinBroker(email, pair, issuer, mintUrl) {
    try {
      const p = await buildPresentation(
        pair, issuer, mintUrl, email, window.location.origin, /* noRegister */ true);
      await apiCall('/wsapi/auth_with_presentation', 'POST', { presentation: p, ephemeral: false });
    } catch (e) {
      console.warn('holder repair re-join failed (non-fatal):', e.message || e);
    }
  }

  // Point this browser's holder cache at `holder` under the account's canonical
  // browsers prefix, and forget the orphan prefix a cold login may have cached.
  async function followHolderCache(holder, dropPrefix) {
    if (dropPrefix) {
      try { localStorage.removeItem('browserid:holder:' + dropPrefix); } catch (e) { /* best-effort */ }
    }
    if (!holder) return;
    try {
      const r = await apiCall(API.browserHolder, 'GET');
      if (r && r.prefix && holder.startsWith(r.prefix + '.')) localStorage.setItem('browserid:holder:' + r.prefix, holder);
    } catch (e) { /* best-effort */ }
  }



  // Handle primary IdP flow: reuse a stored pair, else run the popup.
  async function handlePrimaryIdP(email, addressInfo) {
    showScreen('loading');
    try {
      const domain = email.split('@')[1];
      const mintUrl = addressInfo.access_mint;
      if (!mintUrl) {
        showError(domain + ' runs its own identity provider, but it does not support device sign-in yet.');
        return;
      }

      // Valid stored pair from this IdP → mint straight away.
      const stored = await storedDevicePair(domain, email);
      if (stored) {
        try {
          await ensureBrokerSession(email, stored, domain, mintUrl);
          return await finishSignIn(email, stored, domain, mintUrl);
        } catch (e) {
          // Mint refused (revoked / IdP policy) — drop the pair and re-authorize.
          await Keystore.delDevice(domain, email, 'device');
          await Keystore.delDevice(domain, email, 'config');
        }
      }

      if (!addressInfo.device_auth) {
        showError(domain + ' runs its own identity provider, but it does not support device sign-in yet.');
        return;
      }
      // This browser's stable holder, passed to the IdP so it passthrough-signs
      // the same holder across all identities on this browser.
      const holder = await browserHolder();
      // Redirect mode cannot open a popup (that is why we are here) — hop to
      // the IdP's device-authorization page in THIS tab and resume on return.
      if (state.redirect) {
        return await primaryRedirectHop(email, addressInfo, holder);
      }
      const keys = { device: await Keystore.generate(), config: await Keystore.generate() };
      const parentProof = await parentProofFor(email, new URL(addressInfo.device_auth).origin);
      let certs;
      try {
        // No known browser holder = cold login: hold the popup open so the
        // post-join reconciliation can re-issue under the canonical prefix
        // without a second gesture.
        certs = await primaryPopupFlow(email, addressInfo.device_auth, keys, holder, /* hold */ !holder, parentProof);
      } catch (e) {
        if (e && e.popupBlocked) {
          // Blocked — re-run from a fresh tap gesture (mobile).
          state.pendingPrimary = { email, info: addressInfo, keys, holder, parentProof };
          document.querySelectorAll('.email-display').forEach(el => el.textContent = email);
          document.querySelectorAll('#primary-auth-continue-screen .idp-name')
            .forEach(el => { el.textContent = domain; });
          showScreen('primaryAuthContinue');
          return;
        }
        throw e;
      }
      let pair = await finishPrimaryCerts(email, keys, certs);
      await ensureBrokerSession(email, pair, domain, mintUrl);
      // Unconditional: reconciliation itself decides whether anything needs
      // fixing, and it now has a repair route even when the IdP window is gone
      // (the OAuth-redirect case, which is where cold logins actually land).
      pair = await reconcileBrowserHolder(email, domain, keys, certs, pair, mintUrl, addressInfo.device_auth);
      await finishSignIn(email, pair, domain, mintUrl);
    } catch (e) {
      primaryHopFailed(email, (e && e.message) || e);
    }
  }

  // Same-tab primary hop (redirect mode): park the freshly-generated
  // non-extractable keypairs + the dialog's state in the keystore's pending
  // store (IndexedDB structured-clones CryptoKeys across navigations — the
  // same mechanism mingo-ytrs used), then navigate THIS tab to the IdP's
  // device-authorization page with a return_url pointing back at
  // /dialog/dialog.html?resume=device_auth.
  async function primaryRedirectHop(email, info, holder) {
    const keys = { device: await Keystore.generate(), config: await Keystore.generate() };
    await Keystore.putPending({
      kind: 'device_auth',
      deviceKey: keys.device.privateKey,
      devicePubX: keys.device.publicKeyX,
      configKey: keys.config.privateKey,
      configPubX: keys.config.publicKeyX,
      email,
      domain: email.split('@')[1],
      mintUrl: info.access_mint,
      // Kept so the resume leg can hop back here to repair the holder without
      // a popup (browserid-ng-i8a2).
      deviceAuth: info.device_auth,
      dialog: {
        origin: state.origin,
        redirect: state.redirect,
        sboSign: state.sboSign,
        fedcm: !!state.fedcm,
        provisionEmail: state.provisionEmail,
        parentHint: state.parentHint,
        acceptedFallbacks: state.acceptedFallbacks,
        emails: state.emails
      }
    });
    const resume = window.location.origin + RESUME_PATH;
    const parentProof = await parentProofFor(email, new URL(info.device_auth).origin);
    window.location.assign(
      info.device_auth +
      '#email=' + encodeURIComponent(email) +
      '&device_pubkey=' + encodeURIComponent(keys.device.publicKeyX) +
      '&config_pubkey=' + encodeURIComponent(keys.config.publicKeyX) +
      (holder ? '&holder=' + encodeURIComponent(holder) : '') +
      (parentProof ? '&parent_presentation=' + encodeURIComponent(parentProof) : '') +
      '&return_origin=' + encodeURIComponent(window.location.origin) +
      '&return_url=' + encodeURIComponent(resume)
    );
  }

  // Hand a device-authorization result to the dialog window still waiting on
  // it in primaryPopupFlow (same origin, same browser — BroadcastChannel).
  // Resolves true once that window acknowledges, false if nobody claims it
  // within the grace window (then the caller reports lost state as before).
  // The certs never leave this origin: BroadcastChannel is same-origin by
  // construction, and they arrived in the fragment, never the query.
  function handoffResume(certs, errReason, errPubX) {
    return new Promise((resolve) => {
      let chan = null;
      try { chan = new BroadcastChannel(RESUME_CHANNEL); } catch (e) { return resolve(false); }
      const payload = errReason
        ? { type: 'browserid:device_error', reason: errReason, device_pubkey: errPubX || null }
        : (certs.device_cert && certs.config_cert
          ? { type: 'browserid:device_certs', device_cert: certs.device_cert, config_cert: certs.config_cert }
          : null);
      if (!payload) {
        try { chan.close(); } catch (e) { /* ignore */ }
        return resolve(false);
      }
      const nonce = Math.random().toString(36).slice(2) + Date.now().toString(36);
      let settled = false;
      let retryId = null;
      let giveUpId = null;
      let holdId = null;
      // This window was opened by script (primaryPopupFlow), so it may close
      // itself. If a browser refuses, say something honest instead of sitting
      // on a spinner — the sign-in itself already completed next door.
      function closeSelf() {
        try { window.close(); } catch (e) { /* fall through */ }
        showScreen('loading', 'Signed in — you can close this window.');
      }
      function stopChannel() {
        clearTimeout(holdId);
        try { chan.close(); } catch (e) { /* ignore */ }
      }
      function finish(ok) {
        if (settled) return;
        settled = true;
        clearInterval(retryId);
        clearTimeout(giveUpId);
        resolve(ok);
      }
      chan.onmessage = (ev) => {
        const m = ev.data;
        if (!m || typeof m !== 'object' || m.nonce !== nonce) return;
        if (m.type === 'browserid:device_auth_resume_ack') {
          finish(true);
          clearInterval(retryId);
          if (!m.hold) { stopChannel(); closeSelf(); return; }
          // The dialog may still send us back to the provider to re-issue under
          // the account's real holder — stay put until it says done. Bounded, so
          // a dialog that dies mid-flow doesn't strand this window forever.
          showScreen('loading', 'Finishing sign-in...');
          clearTimeout(holdId);
          holdId = setTimeout(() => { stopChannel(); closeSelf(); }, 60 * 1000);
        } else if (m.type === 'browserid:device_auth_reissue' && m.url) {
          // The holder repair: hop THIS window back to the provider. Navigating
          // a window we already own needs no user gesture — that is the whole
          // point, since the popup-blocker case is exactly what stranded these
          // sign-ins before. The channel is same-origin by construction; we
          // still refuse anything but a secure provider URL.
          let ok = false;
          try {
            const u = new URL(m.url, window.location.href);
            ok = u.protocol === 'https:' || u.hostname === 'localhost' || u.hostname === '127.0.0.1';
          } catch (e) { /* refuse */ }
          if (!ok) return;
          finish(true);
          stopChannel();
          window.location.replace(m.url);
        } else if (m.type === 'browserid:device_auth_done') {
          finish(true);
          stopChannel();
          closeSelf();
        }
      };
      const send = () => {
        try { chan.postMessage({ type: 'browserid:device_auth_resume', nonce, payload }); } catch (e) { /* closed */ }
      };
      send();
      retryId = setInterval(send, 250);
      giveUpId = setTimeout(() => { stopChannel(); finish(false); }, 2500);
    });
  }


  // Returning from the same-tab hop: certs (or an error) ride the fragment;
  // the keys + dialog state come back out of the pending store.
  async function resumeDeviceAuth() {
    showScreen('loading', 'Finishing sign-in...');
    const frag = new URLSearchParams(window.location.hash.replace(/^#/, ''));
    history.replaceState(null, '', window.location.pathname); // certs out of the URL bar
    let pending = null;
    try { pending = await Keystore.getPending(); } catch (e) { /* fall through */ }
    try { await Keystore.clearPending(); } catch (e) { /* best-effort */ }
    const fragCerts = { device_cert: frag.get('device_cert'), config_cert: frag.get('config_cert') };
    // A parked record only belongs to THIS handback if the returned cert
    // certifies the key it parked; otherwise it is the leftover of an
    // abandoned redirect hop and using it would mint an unusable pair.
    if (pending && pending.kind === 'device_auth' && fragCerts.device_cert &&
        certKeyConflicts(fragCerts.device_cert, pending.devicePubX)) {
      pending = null;
    }
    if (!pending || pending.kind !== 'device_auth' || !pending.dialog) {
      // Popup mode with an OAuth-redirecting primary: nothing was ever parked,
      // because the dialog window that opened this popup is still open and
      // still holds the keys AND the RP response path. Hand the result to it
      // and get out of the way — it finishes exactly as on the postMessage
      // path. Only when nobody claims the result is the state really lost.
      if (await handoffResume(fragCerts, frag.get('device_error'), frag.get('device_pubkey'))) return;
      showError('Sign-in state was lost — go back to the site and click sign in again.');
      return;
    }
    state.origin = pending.dialog.origin;
    state.redirect = pending.dialog.redirect;
    state.sboSign = normalizeSboSign(pending.dialog.sboSign);
    state.provisionEmail = pending.dialog.provisionEmail || null;
    state.parentHint = pending.dialog.parentHint || null;
    state.acceptedFallbacks = pending.dialog.acceptedFallbacks || null;
    state.emails = pending.dialog.emails || [];
    maybeShowFedcmOptin(!!pending.dialog.fedcm);
    document.querySelectorAll('.rp-name').forEach(el => {
      try { el.textContent = new URL(state.origin).hostname; } catch (e) { /* leave */ }
    });
    const errReason = frag.get('device_error');
    if (errReason) {
      primaryHopFailed(pending.email, errReason);
      return;
    }
    const certs = fragCerts;
    if (!certs.device_cert || !certs.config_cert) {
      showError('Your email provider returned no certificates — try again.');
      return;
    }
    const keys = {
      device: { privateKey: pending.deviceKey, publicKeyX: pending.devicePubX },
      config: { privateKey: pending.configKey, publicKeyX: pending.configPubX }
    };
    try {
      const pair = await finishPrimaryCerts(pending.email, keys, certs);
      if (pending.holderHop) {
        // THIS leg is the repair. Force the re-join (rather than relying on
        // ensureBrokerSession, which no-ops once the email is on the account)
        // so the broker records the corrected cert, which completes the move
        // and drops the orphan's rows.
        await rejoinBroker(pending.email, pair, pending.domain, pending.mintUrl);
        await followHolderCache(certHolder(pair.device.cert), pending.orphanPrefix);
      } else {
        await ensureBrokerSession(pending.email, pair, pending.domain, pending.mintUrl);
        const issued = certHolder(pair.device.cert);
        pending.orphanPrefix = issued && issued.includes('.')
          ? issued.slice(0, issued.indexOf('.')) : null;
      }
      await finishSignIn(pending.email, pair, pending.domain, pending.mintUrl);
    } catch (e) {
      showError(e.message || String(e));
    }
  }

  // --- handle-identity claims (browserid-ng-xcy6) --------------------------
  //
  // A handle identity (`me@dan.bsky.social`) is an ordinary broker-issued
  // secondary identity whose OWNERSHIP proof runs at the bsky bridge instead
  // of an email loop: one navigation out to the bridge's claim page, one
  // return carrying a short-lived signed attestation, which we redeem at the
  // broker. From there completeSignIn runs unchanged.

  // Popup lane. Resolves with the attestation string.
  function claimPopupFlow(email, claimUrl) {
    return new Promise((resolve, reject) => {
      const claimOrigin = new URL(claimUrl).origin;
      const url = claimUrl +
        '#email=' + encodeURIComponent(email) +
        '&return_origin=' + encodeURIComponent(window.location.origin);
      const popup = window.open(url, 'browserid_handle_claim', 'width=600,height=700');
      if (!popup) {
        reject({ popupBlocked: true });
        return;
      }
      showScreen('loading', 'Verifying your Bluesky handle...');

      const TIMEOUT_MS = 3 * 60 * 1000;
      let timeoutId = null;
      let pollId = null;
      let chan = null;
      // Set when the claim page announces its OAuth navigation: a subsequent
      // `popup.closed` is COOP severing the handle, not the user cancelling.
      let expectingHandoff = false;
      let settled = false;

      function cleanup() {
        clearTimeout(timeoutId);
        clearInterval(pollId);
        window.removeEventListener('message', onMessage);
        if (chan) { try { chan.close(); } catch (e) { /* closed */ } chan = null; }
      }
      function finish(err, attestation) {
        if (settled) return;
        settled = true;
        cleanup();
        if (err) reject(err); else resolve(attestation);
      }

      function onMessage(ev) {
        if (ev.origin !== claimOrigin) return;
        const d = ev.data || {};
        if (d.email && String(d.email).toLowerCase() !== email.toLowerCase()) return;
        if (d.type === 'browserid:handle_claim_pending') { expectingHandoff = true; return; }
        if (d.type === 'browserid:handle_attestation') finish(null, d.attestation);
        else if (d.type === 'browserid:handle_error') {
          finish(new Error(d.reason || 'handle verification failed'));
        }
      }
      window.addEventListener('message', onMessage);

      // After the OAuth hop the popup's opener is severed; the result comes
      // back through our resume page on this same-origin channel instead.
      try {
        chan = new BroadcastChannel(CLAIM_RESUME_CHANNEL);
        chan.onmessage = (ev) => {
          const m = ev.data || {};
          if (m.type !== 'browserid:handle_claim_result') return;
          if (String(m.email || '').toLowerCase() !== email.toLowerCase()) return;
          try { chan.postMessage({ type: 'browserid:handle_claim_ack', nonce: m.nonce }); } catch (e) { /* closed */ }
          if (m.attestation) finish(null, m.attestation);
          else finish(new Error(m.reason || 'handle verification failed'));
        };
      } catch (e) { /* unsupported: postMessage lane only */ }

      timeoutId = setTimeout(() => {
        try { popup.close(); } catch (e) { /* gone */ }
        finish(new Error('Timed out waiting for Bluesky verification'));
      }, TIMEOUT_MS);
      pollId = setInterval(() => {
        if (popup.closed && !expectingHandoff) {
          finish(new Error('The verification window was closed'));
        }
      }, 500);
    });
  }

  // Same-tab hop (redirect mode): park the dialog's state, navigate to the
  // claim page with a return_url back to our resume entry point. Unlike the
  // primary hop there are no keys to park — the attestation is the only
  // thing that crosses back.
  async function claimRedirectHop(email, info) {
    await Keystore.putPending({
      kind: 'handle_claim',
      email,
      dialog: {
        origin: state.origin,
        redirect: state.redirect,
        sboSign: state.sboSign,
        fedcm: !!state.fedcm,
        provisionEmail: state.provisionEmail,
        parentHint: state.parentHint,
        acceptedFallbacks: state.acceptedFallbacks,
        emails: state.emails
      }
    });
    const resume = window.location.origin + CLAIM_RESUME_PATH;
    window.location.assign(
      info.claim +
      '#email=' + encodeURIComponent(email) +
      '&return_origin=' + encodeURIComponent(window.location.origin) +
      '&return_url=' + encodeURIComponent(resume)
    );
  }

  // Redeem the attestation at the broker. apiCall attaches the session CSRF
  // automatically when one exists (the add-to-signed-in-account case); a
  // cold claim has no session and the broker requires none.
  async function redeemHandleAttestation(email, attestation) {
    return await apiCall(API.completeHandleClaim, 'POST', { email, attestation });
  }

  async function handleAtprotoClaim(email, info) {
    if (!info.claim) {
      showError('This identity needs Bluesky verification, but the service for it is unavailable.');
      return;
    }
    if (state.redirect) return await claimRedirectHop(email, info);
    let attestation;
    try {
      attestation = await claimPopupFlow(email, info.claim);
    } catch (e) {
      if (e && e.popupBlocked) {
        // Blocked — re-run from a fresh tap gesture (mobile).
        state.pendingClaim = { kind: 'atproto', email, info };
        document.querySelectorAll('.claim-handle').forEach(el => {
          el.textContent = email.split('@')[1];
        });
        document.querySelectorAll('.claim-provider').forEach(el => { el.textContent = 'Bluesky'; });
        showScreen('claimContinue');
        return;
      }
      showError('Bluesky verification failed: ' + (e.message || e));
      return;
    }
    try {
      showScreen('loading', 'Finishing sign-in...');
      await redeemHandleAttestation(email, attestation);
      await completeSignIn(email, true);
    } catch (e) {
      showError('Could not complete sign-in: ' + (e.message || e));
    }
  }

  // Hand a claim result to the dialog window still waiting in
  // claimPopupFlow (same origin — BroadcastChannel). Resolves true once
  // that window acknowledges, false if nobody claims it.
  function handoffClaimResume(email, attestation, errReason) {
    return new Promise((resolve) => {
      let chan = null;
      try { chan = new BroadcastChannel(CLAIM_RESUME_CHANNEL); } catch (e) { return resolve(false); }
      if (!email || (!attestation && !errReason)) {
        try { chan.close(); } catch (e) { /* ignore */ }
        return resolve(false);
      }
      const nonce = Math.random().toString(36).slice(2) + Date.now().toString(36);
      const payload = {
        type: 'browserid:handle_claim_result',
        email,
        attestation: attestation || null,
        reason: errReason || null,
        nonce
      };
      let settled = false;
      let retryId = null;
      chan.onmessage = (ev) => {
        const m = ev.data || {};
        if (m.type !== 'browserid:handle_claim_ack' || m.nonce !== nonce || settled) return;
        settled = true;
        clearInterval(retryId);
        try { chan.close(); } catch (e) { /* ignore */ }
        // This window was opened by script; if the browser refuses to close
        // it, say something honest — the sign-in completed next door.
        window.close();
        showScreen('loading', 'Signed in — you can close this window.');
        resolve(true);
      };
      try { chan.postMessage(payload); } catch (e) { /* ignore */ }
      retryId = setInterval(() => { try { chan.postMessage(payload); } catch (e) { /* ignore */ } }, 300);
      setTimeout(() => {
        if (settled) return;
        clearInterval(retryId);
        try { chan.close(); } catch (e) { /* ignore */ }
        resolve(false);
      }, 3000);
    });
  }

  // Entry point for /dialog/dialog.html?resume=handle_claim — the return leg
  // of both the redirect lane and the COOP-severed popup lane.
  async function resumeHandleClaim() {
    showScreen('loading', 'Finishing sign-in...');
    const frag = new URLSearchParams(window.location.hash.replace(/^#/, ''));
    history.replaceState(null, '', window.location.pathname); // attestation out of the URL bar
    const email = frag.get('email') || '';
    const attestation = frag.get('handle_attestation');
    const errReason = frag.get('handle_error');

    let pending = null;
    try { pending = await Keystore.getPending(); } catch (e) { /* fall through */ }
    if (pending && pending.kind !== 'handle_claim') pending = null;
    if (pending) { try { await Keystore.clearPending(); } catch (e) { /* best-effort */ } }

    if (!pending || !pending.dialog) {
      // Popup lane: the dialog window that opened the claim popup is still
      // open and still holds the RP response path — hand the result over.
      if (await handoffClaimResume(email, attestation, errReason)) return;
      showError('Sign-in state was lost — go back to the site and click sign in again.');
      return;
    }

    state.origin = pending.dialog.origin;
    state.redirect = pending.dialog.redirect;
    state.sboSign = normalizeSboSign(pending.dialog.sboSign);
    state.provisionEmail = pending.dialog.provisionEmail || null;
    state.parentHint = pending.dialog.parentHint || null;
    state.acceptedFallbacks = pending.dialog.acceptedFallbacks || null;
    state.emails = pending.dialog.emails || [];
    maybeShowFedcmOptin(!!pending.dialog.fedcm);
    document.querySelectorAll('.rp-name').forEach(el => {
      try { el.textContent = new URL(state.origin).hostname; } catch (e) { /* leave */ }
    });

    if (errReason) {
      showError('Bluesky verification failed: ' + errReason);
      return;
    }
    const claimed = pending.email || email;
    if (!attestation || !claimed) {
      showError('Bluesky verification returned nothing — try again.');
      return;
    }
    if (email && claimed.toLowerCase() !== email.toLowerCase()) {
      showError('Sign-in state did not match — try again.');
      return;
    }
    try {
      await redeemHandleAttestation(claimed, attestation);
      await completeSignIn(claimed, true);
    } catch (e) {
      showError(e.message || String(e));
    }
  }

  // --- OIDC (Google) claims (browserid-ng-qer8) -----------------------------
  //
  // A Google-hosted mailbox (gmail.com, or a Workspace domain whose MX is
  // Google) can be claimed by signing in with Google instead of a mailed
  // code. One navigation out to the broker's /oidc/claim (which 302s to
  // Google), one return to /dialog/dialog.html?resume=oidc_claim — by which
  // time the broker's /oidc/callback has verified the ID token and attached
  // the identity to a session, cookie included. "Redeem" therefore collapses
  // to completing sign-in on that session. The SMTP loop stays an
  // equal-strength fallback ceremony on the broker for the same domain.

  // Mirror the broker's Gmail normalization (dots/+tag collapse on consumer
  // domains) so the typed address recognizes the canonical one the callback
  // attached.
  function normalizeGoogleEmail(email) {
    const lower = String(email || '').toLowerCase();
    const at = lower.lastIndexOf('@');
    if (at < 0) return lower;
    let local = lower.slice(0, at);
    const domain = lower.slice(at + 1);
    if (domain === 'gmail.com' || domain === 'googlemail.com') {
      local = local.split('+')[0].replace(/\./g, '');
    }
    return local + '@' + domain;
  }

  function oidcEmailsMatch(a, b) {
    return normalizeGoogleEmail(a) === normalizeGoogleEmail(b);
  }

  function oidcClaimUrl(email, info) {
    return info.claim + '?email=' + encodeURIComponent(email);
  }

  // A bridge claim refused with "password required" (kts0): the address
  // belongs to a password-backed account, and mailbox/domain proof alone must
  // not bind it (epic shyj). Confirm the password, then re-run the claim
  // under that session — the attach leg links the bridge to the account
  // (upgrading a grandfathered SMTP-proven record to E2) and records the
  // mint grant, so sign-in completes without a second ceremony.
  function passwordStepUpForClaim(kind, email, info, provider) {
    state.email = email;
    state.pendingClaimAfterAuth = { kind, email, info };
    document.querySelectorAll('.email-display').forEach(el => el.textContent = email);
    const hint = document.getElementById('password-hint');
    if (hint) {
      hint.textContent = 'Confirm your password once to link ' + provider +
        ' sign-in to this address — after that, ' + provider + ' alone signs you in.';
      hint.hidden = false;
    }
    showPasswordScreen();
  }

  // Popup lane. Resolves with the attached (broker-normalized) email.
  function oidcPopupFlow(email, info) {
    return new Promise((resolve, reject) => {
      const popup = window.open(oidcClaimUrl(email, info), 'browserid_oidc_claim', 'width=600,height=700');
      if (!popup) {
        reject({ popupBlocked: true });
        return;
      }
      showScreen('loading', 'Signing you in with Google...');

      const TIMEOUT_MS = 3 * 60 * 1000;
      let timeoutId = null;
      let chan = null;
      let settled = false;

      function cleanup() {
        clearTimeout(timeoutId);
        if (chan) { try { chan.close(); } catch (e) { /* closed */ } chan = null; }
      }
      function finish(err, attachedEmail) {
        if (settled) return;
        settled = true;
        cleanup();
        if (err) reject(err); else resolve(attachedEmail);
      }

      // The popup 302s straight to Google, whose COOP severs our window
      // handle — popup.closed cannot distinguish "user closed it" from
      // "still signing in", so there is no closed-poll here. The result
      // arrives on this same-origin channel from the resume page;
      // abandonment falls to the timeout.
      try {
        chan = new BroadcastChannel(OIDC_RESUME_CHANNEL);
        chan.onmessage = (ev) => {
          const m = ev.data || {};
          if (m.type !== 'browserid:oidc_claim_result') return;
          // An error may arrive without an email (the broker had no flow to
          // name it with); any waiting claim accepts those — concurrent OIDC
          // claims in one browser are not a real case.
          const anonymousError = !m.ok && !m.email;
          if (!anonymousError && !oidcEmailsMatch(email, m.email)) return;
          try { chan.postMessage({ type: 'browserid:oidc_claim_ack', nonce: m.nonce }); } catch (e) { /* closed */ }
          if (m.ok) finish(null, m.email);
          else finish(new Error(m.reason || 'Google sign-in failed'));
        };
      } catch (e) {
        // No BroadcastChannel: the popup result cannot reach us — use the
        // same-tab lane instead of hanging until the timeout.
        try { popup.close(); } catch (e2) { /* gone */ }
        reject({ popupBlocked: true });
        return;
      }

      timeoutId = setTimeout(() => {
        try { popup.close(); } catch (e) { /* gone */ }
        finish(new Error('Timed out waiting for Google sign-in'));
      }, TIMEOUT_MS);
    });
  }

  // Same-tab hop (redirect mode): park the dialog's state and navigate. The
  // broker's callback redirects to our resume entry point by itself — no
  // return_url crosses, and no keys are parked (the session cookie is the
  // only thing that comes back).
  async function oidcRedirectHop(email, info) {
    await Keystore.putPending({
      kind: 'oidc_claim',
      email,
      dialog: {
        origin: state.origin,
        redirect: state.redirect,
        sboSign: state.sboSign,
        fedcm: !!state.fedcm,
        provisionEmail: state.provisionEmail,
        parentHint: state.parentHint,
        acceptedFallbacks: state.acceptedFallbacks,
        emails: state.emails
      }
    });
    window.location.assign(oidcClaimUrl(email, info));
  }

  async function handleOidcClaim(email, info) {
    if (!info.claim) {
      showError('This identity needs Google sign-in, but it is unavailable right now.');
      return;
    }
    if (state.redirect) return await oidcRedirectHop(email, info);
    let attached;
    try {
      attached = await oidcPopupFlow(email, info);
    } catch (e) {
      if (e && e.popupBlocked) {
        // Blocked — re-run from a fresh tap gesture (mobile).
        state.pendingClaim = { kind: 'oidc', email, info };
        document.querySelectorAll('.claim-handle').forEach(el => { el.textContent = email; });
        document.querySelectorAll('.claim-provider').forEach(el => { el.textContent = 'Google'; });
        showScreen('claimContinue');
        return;
      }
      // Password-backed account: link Google after a password confirm (kts0).
      if (/password required/i.test(e && e.message || '')) {
        return passwordStepUpForClaim('oidc', email, info, 'Google');
      }
      showError('Google sign-in failed: ' + (e.message || e));
      return;
    }
    try {
      showScreen('loading', 'Finishing sign-in...');
      await completeSignIn(attached, true);
    } catch (e) {
      showError('Could not complete sign-in: ' + (e.message || e));
    }
  }

  // Hand the claim outcome to the dialog window still waiting in
  // oidcPopupFlow (same origin — BroadcastChannel). Resolves true once that
  // window acknowledges, false if nobody claims it.
  function handoffOidcResume(email, ok, errReason) {
    return new Promise((resolve) => {
      let chan = null;
      try { chan = new BroadcastChannel(OIDC_RESUME_CHANNEL); } catch (e) { return resolve(false); }
      // A success with no email is useless to the dialog; an ERROR without
      // one (expired/replayed state — the broker had no flow to name) still
      // hands off, so the waiting window fails fast instead of timing out.
      if (!email && ok) {
        try { chan.close(); } catch (e) { /* ignore */ }
        return resolve(false);
      }
      const nonce = Math.random().toString(36).slice(2) + Date.now().toString(36);
      const payload = {
        type: 'browserid:oidc_claim_result',
        email,
        ok: !!ok,
        reason: errReason || null,
        nonce
      };
      let settled = false;
      let retryId = null;
      chan.onmessage = (ev) => {
        const m = ev.data || {};
        if (m.type !== 'browserid:oidc_claim_ack' || m.nonce !== nonce || settled) return;
        settled = true;
        clearInterval(retryId);
        try { chan.close(); } catch (e) { /* ignore */ }
        // This window was opened by script; if the browser refuses to close
        // it, say something honest — the sign-in completed next door.
        window.close();
        showScreen('loading', 'Signed in — you can close this window.');
        resolve(true);
      };
      try { chan.postMessage(payload); } catch (e) { /* ignore */ }
      retryId = setInterval(() => { try { chan.postMessage(payload); } catch (e) { /* ignore */ } }, 300);
      setTimeout(() => {
        if (settled) return;
        clearInterval(retryId);
        try { chan.close(); } catch (e) { /* ignore */ }
        resolve(false);
      }, 3000);
    });
  }

  // Entry point for /dialog/dialog.html?resume=oidc_claim — the return leg
  // of both lanes. The identity is already attached (or the attempt already
  // failed); the fragment only says which.
  async function resumeOidcClaim() {
    showScreen('loading', 'Finishing sign-in...');
    const frag = new URLSearchParams(window.location.hash.replace(/^#/, ''));
    history.replaceState(null, '', window.location.pathname); // status out of the URL bar
    const email = frag.get('email') || '';
    const ok = frag.get('status') === 'ok';
    const errReason = frag.get('oidc_error');

    let pending = null;
    try { pending = await Keystore.getPending(); } catch (e) { /* fall through */ }
    if (pending && pending.kind !== 'oidc_claim') pending = null;
    if (pending) { try { await Keystore.clearPending(); } catch (e) { /* best-effort */ } }

    if (!pending || !pending.dialog) {
      // Popup lane: the dialog window that opened the claim popup is still
      // open and still holds the RP response path — hand the result over.
      if (await handoffOidcResume(email, ok, errReason)) return;
      // No taker (or no email to hand off, e.g. an expired/replayed state
      // reaches the callback with no flow): show the REAL reason when we
      // have one instead of the generic lost-state message.
      if (!ok && errReason) {
        showError('Google sign-in failed: ' + errReason);
        return;
      }
      showError('Sign-in state was lost — go back to the site and click sign in again.');
      return;
    }

    state.origin = pending.dialog.origin;
    state.redirect = pending.dialog.redirect;
    state.sboSign = normalizeSboSign(pending.dialog.sboSign);
    state.provisionEmail = pending.dialog.provisionEmail || null;
    state.parentHint = pending.dialog.parentHint || null;
    state.acceptedFallbacks = pending.dialog.acceptedFallbacks || null;
    state.emails = pending.dialog.emails || [];
    maybeShowFedcmOptin(!!pending.dialog.fedcm);
    document.querySelectorAll('.rp-name').forEach(el => {
      try { el.textContent = new URL(state.origin).hostname; } catch (e) { /* leave */ }
    });

    if (!ok) {
      // Redirect lane's password-backed refusal (kts0): same step-up as the
      // popup lane — the claim re-runs after the password confirm.
      if (/password required/i.test(errReason || '')) {
        try {
          const target = email || pending.email;
          return passwordStepUpForClaim('oidc', target, await checkEmail(target), 'Google');
        } catch (e) { /* fall through to the generic error */ }
      }
      showError('Google sign-in failed: ' + (errReason || 'try again'));
      return;
    }
    const claimed = email || pending.email;
    if (!claimed) {
      showError('Google sign-in returned nothing — try again.');
      return;
    }
    if (pending.email && !oidcEmailsMatch(pending.email, claimed)) {
      showError('Sign-in state did not match — try again.');
      return;
    }
    try {
      await completeSignIn(claimed, true);
    } catch (e) {
      showError(e.message || String(e));
    }
  }

  // Complete sign-in for a broker-rooted (secondary) email: reuse or issue the
  // device pair under the session, then present. `_afterBridge` marks the
  // re-entry from a just-completed bridge proof, so a refused delegated mint
  // can't loop back into the bridge forever; `_reissued` marks the one retry
  // after dropping a dead cached pair.
  async function completeSignIn(email, _afterBridge, _reissued) {
    try {
      showScreen('loading');
      // Session-first (v2nb, owner decision): cached certs are an ISSUANCE
      // shortcut, never a sign-in credential. Without a live broker session,
      // run the provenance-appropriate re-auth — bridge claim for E2 (which
      // may be silent on a live Google/Bluesky session), password otherwise —
      // and that path re-enters here with the session established.
      const sess = await apiCall(API.sessionContext);
      if (!sess.authenticated) {
        if (!_afterBridge) {
          const info = await checkEmail(email);
          if (info.proof === 'oidc') return await handleOidcClaim(email, info);
          if (info.proof === 'atproto') return await handleAtprotoClaim(email, info);
        }
        state.email = email;
        document.querySelectorAll('.email-display').forEach(el => el.textContent = email);
        showPasswordScreen();
        return;
      }
      const issuer = state.brokerDomain || location.hostname;
      // E3→E2 upgrade nudge (kts0 follow-up): a bridge-ceremony domain whose
      // RECORD is still SMTP-proven (grandfathered) upgrades on first dialog
      // use even under a live session — otherwise cached pre-upgrade certs
      // (or plain full-session E3 issuance) suppress the upgrade until they
      // expire. Run the bridge under the session (no password prompt — the
      // session already owns the account; the claim links the record and
      // grants the mint) and drop the stale pair so re-entry issues the
      // fresh E2 certs. Self-extinguishing: the record reads oidc/atproto
      // after the first upgrade.
      if (!_afterBridge) {
        try {
          const info = await checkEmail(email);
          if (info.proof === 'oidc' || info.proof === 'atproto') {
            const owned = await apiCall(API.listEmails);
            state.proofs = owned.proofs || state.proofs;
            const lower = email.toLowerCase();
            // Agent (+tag) and derived identities ride their parent — the
            // bridge proves the PARENT mailbox/handle, never these.
            const excluded = (owned.agents || []).some(a => a.toLowerCase() === lower)
              || (owned.derived || []).some(d => (d.email || '').toLowerCase() === lower);
            const rec = (owned.proofs || []).find(
              p => p.email.toLowerCase() === lower);
            if (!excluded && rec && rec.proof === 'smtp') {
              try {
                await Keystore.delDevice(issuer, email, 'device');
                await Keystore.delDevice(issuer, email, 'config');
              } catch (e) { /* nothing cached */ }
              return info.proof === 'oidc'
                ? await handleOidcClaim(email, info)
                : await handleAtprotoClaim(email, info);
            }
          }
        } catch (e) { /* nudge is best-effort; normal sign-in continues */ }
      }
      let pair = await storedDevicePair(issuer, email);
      if (!pair) {
        pair = await issueDevicePair(email);
      }
      await finishSignIn(email, pair, issuer, API.accessMint);
    } catch (e) {
      // Step-up from the mint chokepoint (u4xz): an SMTP-proven (E3) address
      // under a lightweight session needs the account password to mint. The
      // password form re-authenticates (full session) and re-enters here.
      if (/password required/i.test(e.message)) {
        state.email = email;
        document.querySelectorAll('.email-display').forEach(el => el.textContent = email);
        showPasswordScreen();
        return;
      }
      // A cached pair refused at the mint — revoked (transfer hg2j, class
      // upgrade or sign-out kts0/v2nb) or expired: certs must never outlive
      // their authority, so drop the dead pair and re-enter once; issuance
      // then runs the proper ceremony for the address's provenance.
      if (!_reissued && /revoked|expired/i.test(e.message)) {
        const issuer = state.brokerDomain || location.hostname;
        try {
          await Keystore.delDevice(issuer, email, 'device');
          await Keystore.delDevice(issuer, email, 'config');
        } catch (e2) { /* nothing cached */ }
        return await completeSignIn(email, _afterBridge, true);
      }
      // Delegated mint (u4xz/pr3a): an E2 address only mints against a live
      // bridge proof. Run the bridge once — it may reuse a live Google/Bluesky
      // session silently — and it re-enters here with the grant recorded.
      if (!_afterBridge && /live bridge proof|delegated/i.test(e.message)) {
        try {
          const info = await checkEmail(email);
          if (info.proof === 'oidc') return await handleOidcClaim(email, info);
          if (info.proof === 'atproto') return await handleAtprotoClaim(email, info);
        } catch (e2) { /* fall through to the generic error */ }
      }
      showError('Failed to sign in: ' + e.message);
    }
  }

  // Shared tail: mint + warrant + assertion, record login, return to the RP.
  async function finishSignIn(email, pair, issuer, mintUrl) {
    const pm = state.pendingManaged;
    if (pm && pm.email === email) {
      state.pendingManaged = null;
      try {
        await managedDisclosure(pm.issuer, pm.email);
        try { localStorage.setItem(pm.ackKey, String(Date.now())); } catch (e) { }
      } catch (e) {
        try { await Keystore.delDevice(pm.issuer, pm.email, 'device'); await Keystore.delDevice(pm.issuer, pm.email, 'config'); } catch (x) { }
        throw e;
      }
    }
    const presentation = await buildPresentation(pair, issuer, mintUrl, email);
    // Account-wide, so only once the registry step above admitted this
    // browser (bean 160l): the parent link for a derived identity.
    await recordParentHint(email);
    storeLoggedInState(state.origin, email);
    state.email = email;
    // Kept for the signing-grant consent path: the record is signed with THIS
    // device's config key and pinned to this device's holder (per-device
    // records, spec §7.5).
    state.signingContext = { email, pair };
    returnPresentation(presentation);
  }

  // Single exit for every presentation-returning path. If the RP requested
  // signing grants and stored records don't already cover the request on this
  // device, show the consent card first; otherwise return immediately.
  function returnPresentation(presentation) {
    if (state.kind === 'warrant') {
      // request("warrant"): the sign-in only established WHO signs; the ask
      // itself is the card (spec §7.5 signing grants, present lane).
      state.pendingPresentation = presentation;
      fillConsentCard(state.request.grants);
      showScreen('sboConsent');
      return;
    }
    if (state.kind === 'admission') return runAdmission();
    if (state.kind === 'provision') {
      // request("provision", { code }): the sign-in gave this popup the
      // broker session the approval card needs. Embed the card (same
      // origin) and relay its terminal outcome to the page. Navigating the
      // popup instead would trip WinChan's unload guard (a cancel).
      const frame = document.getElementById('provision-frame');
      const onMsg = (e) => {
        if (e.origin !== location.origin || e.source !== frame.contentWindow) return;
        if (!e.data || e.data.type !== 'browserid:present') return;
        window.removeEventListener('message', onMsg);
        sendResponse({ ...(e.data.d || {}), email: state.email });
      };
      window.addEventListener('message', onMsg);
      frame.src = '/authorize?code=' + encodeURIComponent(state.request.code) + '&present=1';
      showScreen('provision');
      return;
    }
    if (state.sboSign && !sboGrantsCover(state.origin, state.sboSign, state.email)) {
      state.pendingPresentation = presentation;
      fillSboConsentCard();
      showScreen('sboConsent');
      return;
    }
    showScreen('success');
    setTimeout(() => {
      sendResponse(buildResponse(presentation));
    }, 1000);
  }

  // The consent-card copy must state the standing authority plainly (spec §5):
  // auto-mode scopes are silent, repeated signing — say so in the verb;
  // prompt-mode scopes are called out as ask-each-time.
  // Scope → words. A wallet-owned label table (request-kinds README): the
  // requester never supplies card prose. Unknown scopes render raw, capped,
  // control and bidi characters stripped.
  // The table itself lives in common/js/scope-labels.js (shared with the
  // consent, authorize and account pages) so every surface says the same
  // sentence for the same entry — parameters included.
  function scopeVerb(entry) { return window.BrowserIDScopeLabels.label(entry); }
  const sboScopeVerb = scopeVerb;

  // The one warrant card (spec decision: the SBO grant has no wording of
  // its own). `grants` = [{ audience, scopes }].
  function fillConsentCard(grants) {
    const emailEl = screens.sboConsent.querySelector('.email-display');
    if (emailEl) emailEl.textContent = state.email || '';
    const audEl = document.getElementById('sbo-consent-audiences');
    if (audEl) audEl.textContent = grants.map(g => g.audience).join(', ');
    const list = document.getElementById('sbo-consent-scopes');
    if (list) {
      list.textContent = '';
      const seen = {};
      grants.forEach(g => (g.scopes || []).forEach(sc => {
        const label = scopeVerb(sc);
        if (seen[label]) return;
        seen[label] = true;
        const li = document.createElement('li');
        li.textContent = label;
        list.appendChild(li);
      }));
    }
  }
  function fillSboConsentCard() {
    const req = state.sboSign;
    fillConsentCard(req.audiences.map(a => ({ audience: a, scopes: req.scopes })));
  }

  // request("warrant") args → [{ audience, scopes }] or null (fail-closed).
  // Present-lane warrants are SELF-grants only (spec §7.3): no grantee field.
  function normalizeWarrantRequest(v) {
    if (!v || typeof v !== 'object' || !Array.isArray(v.grants)) return null;
    if (!v.grants.length || v.grants.length > 8) return null;
    if (v.grantee !== undefined && v.grantee !== 'self') return null;
    const seen = {};
    const grants = [];
    for (const g of v.grants) {
      if (!g || typeof g !== 'object' || typeof g.audience !== 'string' || !g.audience) return null;
      if (g.audience.includes('*') || /\s/.test(g.audience) || g.audience.length > 512) return null;
      if (seen[g.audience]) return null;
      seen[g.audience] = true;
      if (!Array.isArray(g.scopes) || !g.scopes.length || g.scopes.length > 32) return null;
      // Entries: a scope name, or { scope, mode?, cap?, counterparties?,
      // max_duration? } — well-formed or refused (scope-labels.js `valid`).
      // Passed through VERBATIM: a parameter is the grantor's restriction.
      for (const sc of g.scopes) {
        if (!window.BrowserIDScopeLabels.valid(sc)) return null;
      }
      grants.push({ audience: g.audience, scopes: g.scopes });
    }
    return { grants, message: typeof v.message === 'string' ? v.message.slice(0, 500) : null };
  }

  // Show the "automatically sign in next time" checkbox only when the RP's
  // include.js signalled FedCM support (so embedded dialogs that don't set it
  // never show it). state.fedcm tracks the choice.
  //
  // Only on a fresh identity sign-in — NOT when the RP is provisioning a
  // specific identity (provision_email): that's a sub-step where "auto sign-in
  // next time" doesn't belong and would fire a redundant FedCM chooser.
  function maybeShowFedcmOptin(enabled) {
    state.fedcm = enabled && !state.provisionEmail;
    if (!state.fedcm) return;
    const box = document.getElementById('fedcm-optin');
    const note = document.getElementById('fedcm-optin-note');
    if (box && note) {
      const sync = () => { note.style.display = box.checked ? '' : 'none'; };
      box.addEventListener('change', sync);
      sync();
    }
  }

  // The response returned to the RP. When the RP requested signing grants,
  // report the decision explicitly so it never has to guess. The field keeps
  // its historical name (client compat); it is now derived from stored-record
  // coverage, never a bare boolean grant.
  function buildResponse(presentation) {
    const resp = { presentation, email: state.email };
    if (state.sboSign) {
      resp.sbo_sign_granted = sboGrantsCover(state.origin, state.sboSign, state.email);
    }
    // FedCM opt-in: only if the checkbox was shown (state.fedcm) AND the user
    // actively ticked it. Read at response time so it reflects the real choice
    // on whatever screen they finished on.
    const optin = document.getElementById('fedcm-optin');
    if (state.fedcm && optin && optin.checked) resp.fedcm_optin = true;
    return resp;
  }

  // --- signing grants (spec §5/§7.5, audit M9) -----------------------------
  // A signing grant is a stored browserid-warrant-v2 self-grant whose binding
  // set is {holder: this device, requester: the RP origin}, with sign:sbo:*
  // scopes. Records live in `siteInfo[origin].signing_grants` (audience →
  // JWS) — the same first-party map the signer popup reads. The old
  // `sbo_sign_granted` boolean is retired and wiped (no migration:
  // re-consent once, decided 2026-08-24).

  // Validate the RP's sboSign request shape: { audiences: [...], scopes:
  // [...] } where each scope entry is "sign:sbo:<x>" or { scope, mode }.
  // Anything else — including the legacy boolean — is fail-closed to false.
  function normalizeSboSign(v) {
    if (!v || typeof v !== 'object') {
      if (v) console.warn('browserid: boolean sboSign is retired — pass { audiences, scopes }');
      return false;
    }
    const audiences = Array.isArray(v.audiences) ? v.audiences.map(String).filter(Boolean) : [];
    const scopes = Array.isArray(v.scopes) ? v.scopes : [];
    const scopeOk = s => {
      if (typeof s === 'string') return s.indexOf('sign:sbo:') === 0;
      return !!s && typeof s === 'object' &&
        typeof s.scope === 'string' && s.scope.indexOf('sign:sbo:') === 0 &&
        window.BrowserIDScopeLabels.valid(s);
    };
    if (!audiences.length || audiences.length > 4 ||
        !scopes.length || scopes.length > 8 || !scopes.every(scopeOk)) {
      if (audiences.length || scopes.length) console.warn('browserid: malformed sboSign request — ignoring');
      return false;
    }
    return { audiences, scopes };
  }

  function sboGrantRecords(origin) {
    try {
      const siteInfo = JSON.parse(localStorage.getItem('siteInfo') || '{}');
      return (siteInfo[origin] && siteInfo[origin].signing_grants) || {};
    } catch (e) {
      return {};
    }
  }

  // Does a stored, unexpired record cover every requested (audience, scope)
  // for `origin`, granted to `email`? Decides whether the consent card shows;
  // the popup re-checks everything again per request (spec §6.6 invariant 9).
  function sboGrantsCover(origin, req, email) {
    if (!req) return false;
    const records = sboGrantRecords(origin);
    return req.audiences.every(aud => {
      const c = decodeJws(records[aud] || '');
      if (!c || c.typ !== 'browserid-warrant-v2') return false;
      if (c.grantee !== email || c.audience !== aud) return false;
      if (!c.exp || nowS() + 60 >= c.exp) return false;
      const have = (c.scopes || []).map(s => (typeof s === 'string' ? s : s && s.scope));
      return req.scopes.every(s => have.indexOf(typeof s === 'string' ? s : s.scope) !== -1);
    });
  }

  // One-time cleanup: the pre-M9 origin-keyed boolean grants nothing anymore.
  function wipeLegacySboBooleans() {
    try {
      const siteInfo = JSON.parse(localStorage.getItem('siteInfo') || '{}');
      let dirty = false;
      Object.keys(siteInfo).forEach(o => {
        if (siteInfo[o] && ('sbo_sign_granted' in siteInfo[o])) {
          delete siteInfo[o].sbo_sign_granted;
          dirty = true;
        }
      });
      if (dirty) localStorage.setItem('siteInfo', JSON.stringify(siteInfo));
    } catch (e) { /* best-effort */ }
  }

  // Approve: per audience — allocate the status index (v2 requires the ref;
  // no index ⇒ no record, fail-closed), sign the record with this device's
  // config key, register it (→ /account row), store it for the popup. Only a
  // consent ceremony ever authors these (spec §6.6 invariant 11).
  // sign("warrant"): one self-grant record per { audience, scopes }, signed
  // with this device's config key under the verified requesting origin.
  // Returns { warrants: [JWS…] (in order), config_cert }.
  async function grantRecords(grants) {
    const ctx = state.signingContext;
    if (!grants || !ctx || !ctx.pair) throw new Error('no signed-in device to grant from');
    const holder = certHolder(ctx.pair.device.cert);
    if (!holder) throw new Error('device cert carries no holder');
    const warrants = [];
    for (const g of grants) {
      const scopeStrings = g.scopes.map(s => (typeof s === 'string' ? s : s.scope));
      // Session lane: Registry was configured with this same pair
      // by the sign-in's buildPresentation before signingContext was set.
      const alloc = await Registry.call('POST', '/api/v1/warrants/allocate_status', {
        grantee: ctx.email, audience: g.audience, scopes: scopeStrings
      });
      if (!alloc || !alloc.uri) throw new Error((alloc && alloc.reason) || 'status allocation failed');
      const jws = await signJws(ctx.pair.config.privateKey, WalletSigner.warrantV2Claims({
        email: ctx.email, holder, origin: state.origin,
        audience: g.audience, scopes: g.scopes, status: { uri: alloc.uri, idx: alloc.idx }
      }));
      await Registry.call('POST', '/api/v1/warrants/register', {
        warrant: jws, config_cert: ctx.pair.config.cert
      });
      WalletSigner.storeGrant(state.origin, g.audience, jws);
      warrants.push(jws);
    }
    return { warrants, config_cert: ctx.pair.config.cert };
  }
  function grantSigningRecords() {
    const req = state.sboSign;
    return grantRecords(req.audiences.map(a => ({ audience: a, scopes: req.scopes })));
  }

  // --- request("signature") -------------------------------------------------
  // No sign-in: the stored record for (origin, audience) names the identity;
  // the shared signer enforces channel set, scope, status, and prompt mode.
  function promptSignature(action, envelope) {
    return new Promise(resolve => {
      document.getElementById('sign-prompt-title').textContent = 'Approve this ' + action + '?';
      document.getElementById('sign-prompt-detail').textContent =
        JSON.stringify(WalletSigner.objectSummary(action, envelope), null, 2);
      const ok = document.getElementById('sign-prompt-approve');
      const no = document.getElementById('sign-prompt-decline');
      const done = v => { ok.onclick = no.onclick = null; resolve(v); };
      ok.onclick = () => done(true);
      no.onclick = () => done(false);
      showScreen('signPrompt');
    });
  }
  async function runSignature() {
    const req = state.request || {};
    const audience = typeof req.audience === 'string' ? req.audience : '';
    const envelope = req.object;
    if (!audience || !envelope || typeof envelope !== 'object') {
      return sendResponse({ error: 'bad_request', message: 'signature needs { audience, object }' });
    }
    showScreen('loading', 'Checking your signing grant…');
    const rec = WalletSigner.decodeJws(WalletSigner.storedGrants(state.origin)[audience] || '');
    if (!rec || !rec.grantee) {
      return sendResponse({ error: 'no_grant', message: 'no signing grant for this site and audience' });
    }
    try {
      const out = await WalletSigner.signObject({
        origin: state.origin, email: rec.grantee, audience, envelope, prompt: promptSignature
      });
      sendResponse({ signature: out.signature, presentation: out.cert, pubkey: out.pubkey, email: out.email });
    } catch (e) {
      const code = (e && e.error) || 'sign_failed';
      const map = { not_granted: 'no_grant', prompt_declined: 'denied' };
      sendResponse({ error: map[code] || code, message: (e && e.message) || String(e) });
    }
  }

  // --- request("admission", { code }) ---------------------------------------
  // The resource FILED the request (core §7.5); its page hands us the code.
  // Claim with the browser-verified page origin: equal to the audience
  // origin, it is the audience proof (no well-known fetch). Then the one
  // connection / authoring card, signed here, answered through the
  // registry; the page learns only the status — the record reaches the
  // resource by its own poll.
  function admissionText(id, text) { document.getElementById(id).textContent = text; }
  function fillAdmissionCard(item) {
    const list = document.getElementById('admission-grants');
    list.textContent = '';
    const foot = document.getElementById('admission-foot');
    foot.textContent = '';
    if (item.kind === 'connection') {
      const host = item.client_host || '';
      const name = (item.client_name || '').trim();
      const g = (item.grants || [])[0] || { audience: '', scopes: [] };
      admissionText('admission-title', 'Connect ' + (name || host) + ' to this site?');
      admissionText('admission-lead', "You're connecting " + (name || host) + ' (' + host + ') to ' +
        g.audience + '. It can use the permissions below, attributed to ' + state.email +
        '. You can disconnect it any time from your account page.');
      (g.scopes || []).forEach(sc => {
        const li = document.createElement('li'); li.textContent = scopeVerb(sc); list.appendChild(li);
      });
      document.getElementById('admission-approve').textContent = 'Connect for 90 days';
      if (name) foot.textContent = 'Calls itself \u201c' + name + '\u201d \u2014 as reported by the site. Not checked by browserid.';
    } else {
      admissionText('admission-title', 'Share this site?');
      admissionText('admission-lead', 'You are granting the people below access at this site, attributed to ' + state.email + '.');
      (item.grants || []).forEach(g => {
        const li = document.createElement('li');
        li.textContent = g.grantee + ' \u2014 ' + g.audience + ': ' + (g.scopes || []).map(scopeVerb).join(', ');
        list.appendChild(li);
      });
      document.getElementById('admission-approve').textContent = 'Share';
    }
  }
  async function runAdmission() {
    const code = state.request.code;
    const ctx = state.signingContext;
    showScreen('loading', 'Checking the request\u2026');
    let item, statusUri;
    try {
      item = await Registry.call('POST', '/api/v1/requests/claim', { code, page_origin: state.origin });
      if (!item || !item.kind) throw new Error((item && (item.description || item.reason)) || 'claim failed');
      const listing = await Registry.call('GET', '/api/v1/requests?code=' + encodeURIComponent(code));
      statusUri = listing && listing.status_uri;
      if (!statusUri) throw new Error('registry did not name its status list');
    } catch (e) {
      return sendResponse({ error: 'not_found', message: 'this request could not be claimed here: ' + ((e && e.message) || e) });
    }
    if (item.kind !== 'connection' && item.kind !== 'authoring') {
      return sendResponse({ error: 'unsupported_kind', kind: item.kind });
    }
    if (item.grantor && item.grantor !== '*' && item.grantor.toLowerCase() !== state.email.toLowerCase()) {
      return sendResponse({ error: 'grantor_pinned_mismatch', message: 'this request is for ' + item.grantor });
    }
    fillAdmissionCard(item);
    showScreen('admission');
    const approve = document.getElementById('admission-approve');
    const deny = document.getElementById('admission-deny');
    const respond = async (ok) => {
      approve.onclick = deny.onclick = null;
      showScreen('loading', ok ? 'Recording your approval\u2026' : 'Recording\u2026');
      try {
        let body = { code, approve: ok };
        if (ok) {
          const warrants = [];
          for (const g of (item.grants || [])) {
            if (g.status_idx == null) throw new Error('the registry allocated no status ref');
            const claims = {
              typ: 'browserid-warrant-v2', iat: nowS(), exp: nowS() + 90 * 86400,
              grantor: state.email,
              grantee: item.kind === 'connection' ? state.email : g.grantee,
              binding: item.kind === 'connection'
                ? { kind: 'connection', protocol: 'oauth', id: item.binding_id,
                    client_host: item.client_host, client_name: item.client_name || '' }
                : { kind: 'holder', matcher: '*' },
              audience: g.audience,
            };
            if (g.scopes && g.scopes.length) claims.scopes = g.scopes;
            claims.status = { uri: statusUri, idx: g.status_idx };
            warrants.push(await signJws(ctx.pair.config.privateKey, claims));
          }
          body = { ...body, warrants, config_cert: ctx.pair.config.cert, grantor: state.email };
        }
        const r = await Registry.call('POST', '/api/v1/requests/respond', body);
        if (r && r.error) throw new Error(r.description || r.reason || r.error);
        sendResponse({ status: ok ? 'approved' : 'denied', email: state.email, return_url: r && r.return_url });
      } catch (e) {
        showError('Could not record your answer: ' + ((e && e.message) || e));
      }
    };
    approve.onclick = () => respond(true);
    deny.onclick = () => respond(false);
  }

  // The request parameters every intake path reads (WinChan, postMessage,
  // dev lane): kind + args, plus the login-kind options.
  function readRequest(p) {
    p = p || {};
    state.kind = (p.kind === undefined || p.kind === null || p.kind === 'login') ? 'login' : String(p.kind);
    state.request = null;
    if (state.kind === 'warrant') state.request = normalizeWarrantRequest(p.request);
    else if (state.kind === 'signature' || state.kind === 'admission' || state.kind === 'provision') state.request = (p.request && typeof p.request === 'object') ? p.request : null;
    state.sboSign = state.kind === 'login' ? normalizeSboSign(p.sboSign) : false;
    // login keeps its provisionEmail option; request("provision", { code,
    // identity }) may name the identity that must sign (the request's
    // grantor pin, e.g. a site's own handle for you) so the dialog drives
    // it straight through its issuer instead of showing the chooser.
    state.parentHint = (state.kind === 'login' && typeof p.parent === 'string' && /^[^@\s]+@[^@\s]+$/.test(p.parent))
      ? p.parent.toLowerCase() : null;
    state.provisionEmail = state.kind === 'login' ? (p.provisionEmail || null)
      : (state.kind === 'provision' && state.request && typeof state.request.identity === 'string'
          && /^[^@\s]+@[^@\s]+$/.test(state.request.identity)) ? state.request.identity.toLowerCase() : null;
    state.acceptedFallbacks = normalizeAcceptedFallbacks(p.acceptedFallbacks);
  }

  // Communication with parent window
  function sendResponse(data) {
    // Redirect mode: hand the payload back in the URL fragment of a fresh RP
    // page load. location.replace keeps this dialog page out of history so
    // Back never re-enters a spent sign-in.
    if (state.redirect) {
      data.state = state.redirect.state;
      window.location.replace(state.redirect.returnTo + '#browserid=' + b64urlJson(data));
      return;
    }
    // WinChan callback takes precedence
    if (state.winchanCallback) {
      state.winchanCallback(data);
      state.winchanCallback = null;
      return;
    }
    // Fallback to postMessage for simple popup case
    if (window.opener) {
      window.opener.postMessage(data, state.origin);
      window.close();
    } else if (window.parent !== window) {
      window.parent.postMessage(data, state.origin);
    } else if (state.callback) {
      state.callback(data);
    }
  }

  function sendCancel() {
    if (state.redirect) {
      sendResponse({ cancelled: true });
      return;
    }
    if (state.winchanCallback) {
      state.winchanCallback(null);
      state.winchanCallback = null;
    } else {
      sendResponse({ presentation: null, cancelled: true });
    }
  }

  // Event handlers
  function setupEventHandlers() {
    // A bare handle ("dan.bsky.social") is the most likely way to get the
    // Bluesky path wrong. The input stays type=email — the identity IS an
    // email, and native validation should keep saying so — but when
    // validation blocks a handle-shaped value, teach the address it maps to
    // instead of showing the browser's generic bubble (browserid-ng-xcy6).
    // The bare handle is never accepted as an identity; it is only how
    // ownership gets proven once the address form is right.
    document.getElementById('email').addEventListener('invalid', (e) => {
      const val = e.target.value.trim();
      if (!val || val.indexOf('@') !== -1) return; // native message is right
      if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(val)) return;
      e.preventDefault();
      const err = document.getElementById('email-error');
      err.textContent = '';
      const suggested = 'me@' + val.toLowerCase();
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.textContent = 'Did you mean ' + suggested + '?';
      btn.style.cssText = 'background:none;border:none;padding:0;font:inherit;color:inherit;text-decoration:underline;cursor:pointer';
      btn.addEventListener('click', () => {
        document.getElementById('email').value = suggested;
        err.textContent = '';
        document.getElementById('email-form').requestSubmit();
      });
      err.appendChild(document.createTextNode('Your browserid is an address at your handle. '));
      err.appendChild(btn);
    });

    // Email form
    document.getElementById('email-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const email = document.getElementById('email').value.trim().toLowerCase();

      if (!email) {
        document.getElementById('email-error').textContent = 'Email is required';
        return;
      }

      // Same state machine as the chooser — handleEmailChosen branches on
      // domain facts (type/proof) and only sees account `state` when this
      // session owns the address (audit M7), so typing a stranger's email
      // reveals nothing about their account.
      await handleEmailChosen(email);
    });

    // Password form (sign in)
    document.getElementById('password-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const password = document.getElementById('password').value;

      if (!password) {
        document.getElementById('password-error').textContent = 'Password is required';
        return;
      }

      showScreen('loading');

      try {
        await apiCall(API.authenticate, 'POST', {
          email: state.email,
          pass: password,
          ephemeral: false
        });
        // The registry login page's check is this same password: keep it
        // for the session lane (registry-api-v1 §4.2) this run only.
        state.typedPassword = password;
        // Next time on this browser, lead with the password for this address.
        rememberPasswordUsed(state.email);

        // A bridge claim that was waiting on this password confirm (kts0):
        // re-run it under the fresh session — the attach leg links/upgrades
        // the record and records the mint grant, then completes sign-in.
        const claim = state.pendingClaimAfterAuth;
        if (claim) {
          state.pendingClaimAfterAuth = null;
          const info = claim.info || await checkEmail(claim.email);
          return claim.kind === 'atproto'
            ? await handleAtprotoClaim(claim.email, info)
            : await handleOidcClaim(claim.email, info);
        }
        // Only NOW that the session owns the address can the server say
        // whether it is re-verification-pending (kgb9) — a cold flow can't
        // learn that before authenticating (audit M7). If so, stage the
        // fresh SMTP challenge instead of a mint that would be refused.
        const info = await checkEmail(state.email).catch(() => null);
        if (info && info.state === 'unverified') {
          await apiCall(API.stageEmail, 'POST', { email: state.email });
          state.newEmail = state.email;
          showScreen('addEmailVerify');
          return;
        }
        await completeSignIn(state.email);
      } catch (e) {
        showScreen('password');
        document.getElementById('password-error').textContent = e.message;
      }
    });

    // Sign-in code form (the optimistic password screen's escape hatch,
    // audit M7): choose a password, get a mailed code. One flow whether the
    // address is brand new OR an existing account without/with a forgotten
    // password — the server decides which after the code proves the mailbox
    // (stage/complete_signin_code), so the dialog never needs to know.
    document.getElementById('create-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const password = document.getElementById('create-password').value;
      const confirmPassword = document.getElementById('confirm-password').value;

      if (password.length < 8) {
        document.getElementById('create-password-error').textContent = 'Password must be at least 8 characters';
        return;
      }

      if (password !== confirmPassword) {
        document.getElementById('confirm-password-error').textContent = 'Passwords do not match';
        return;
      }

      showScreen('loading');

      // Reset from the add-this-browser step: the mailbox is already proven
      // in this session, so the new password is all that is needed.
      if (state.resetUnderProof) {
        try {
          const done = await apiCall(API.mailboxReset, 'POST', { email: state.email, pass: password });
          state.resetUnderProof = false;
          state.pendingCreatePass = password;
          await finishReset(done);
        } catch (e) {
          showScreen('create');
          document.getElementById('create-password-error').textContent = e.message;
        }
        return;
      }

      try {
        await apiCall(API.stageSigninCode, 'POST', {
          email: state.email,
          pass: password
        });

        // Keep the just-chosen password: after the code lands, one
        // authenticate call signs in FULL and mints without asking again.
        state.pendingCreatePass = password;
        state.mailboxProof = false;
        showVerifyScreen({ mailbox: false });
      } catch (e) {
        showScreen('create');
        document.getElementById('create-password-error').textContent = e.message;
      }
    });

    // Verification form (completes the sign-in code flow)
    document.getElementById('verify-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const code = document.getElementById('verification-code').value.trim();

      if (!code || code.length !== 6) {
        document.getElementById('verify-error').textContent = 'Please enter the 6-digit code';
        return;
      }

      showScreen('loading');

      try {
        // The cold mailbox proof (bean zjyw): the code alone. Either it
        // enrols this browser (a new address, or an account whose rule one
        // proof meets) and sign-in continues, or nothing is issued and the
        // person adds the browser another way.
        if (state.mailboxProof) {
          const proof = await apiCall(API.completeMailboxCode, 'POST', { email: state.email, token: code });
          state.mailboxProof = false;
          if (proof.enrolled) return await completeSignIn(state.email);
          return await mailboxAddBrowser(state.email, proof.account, !!proof.has_password);
        }
        const done = await apiCall(API.completeSigninCode, 'POST', { email: state.email, token: code });
        // Completion set the staged password on the (new or existing)
        // account but minted no session.
        await finishReset(done);
      } catch (e) {
        showScreen('verify');
        document.getElementById('verify-error').textContent = e.message;
      }
    });

    // Set password form: signed-in passwordless account choosing its first
    // password — the session proves control, so no mailed code (iudv).
    document.getElementById('set-password-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const password = document.getElementById('set-password-input').value;

      if (password.length < 8) {
        document.getElementById('set-password-error').textContent = 'Password must be at least 8 characters';
        return;
      }

      showScreen('loading');

      try {
        await apiCall(API.setPassword, 'POST', { pass: password });
        await completeSignIn(state.email);
      } catch (e) {
        showScreen('setPassword');
        document.getElementById('set-password-error').textContent = e.message;
      }
    });

    // Forgot password: same unified code flow (8gqm — the classic
    // stage_reset lane is retired; choosing a new password up front and
    // confirming with the mailed code IS the reset).
    document.getElementById('forgot-password-link').addEventListener('click', (e) => {
      e.preventDefault();
      state.resetUnderProof = false;
      showSigninCodeScreen();
    });

    // "Email me a code" on the optimistic password screen: the mailbox
    // proof, for people with no account or no password. Resolved
    // server-side after the code, so choosing it discloses nothing.
    document.getElementById('email-code-link').addEventListener('click', (e) => {
      e.preventDefault();
      startMailboxCode(state.email);
    });
    // "I have a password" on the cold code screen.
    document.getElementById('verify-password-link').addEventListener('click', (e) => {
      e.preventDefault();
      state.mailboxProof = false;
      showPasswordScreen({ optimistic: true });
    });


    // Pick email form
    document.getElementById('pick-email-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const selected = document.querySelector('input[name="selected-email"]:checked');

      if (!selected) {
        return;
      }

      state.email = selected.value;
      await handleEmailChosen(state.email);
    });

    // Agents disclosure on the picker: collapsed by default; hidden entirely
    // (in populateEmailList) when the account has no agent identities.
    const agentsToggle = document.getElementById('agents-toggle');
    if (agentsToggle) agentsToggle.addEventListener('click', () => {
      const section = document.getElementById('agents-section');
      const open = section.classList.toggle('open');
      const chev = agentsToggle.querySelector('.chev');
      if (chev) chev.textContent = open ? '▾' : '▸';
    });

    // Add email link - go to add email screen (not login screen)
    document.getElementById('add-email-link').addEventListener('click', (e) => {
      e.preventDefault();
      // Cold remembered chooser (v2nb): there is no session, so the add-email
      // flow (session-gated stage_email) can't run — type an address instead.
      if (state.coldChooser) {
        showScreen('email');
        return;
      }
      document.getElementById('new-email').value = '';
      document.getElementById('add-email-error').textContent = '';
      showScreen('addEmail');
    });

    // Add email form
    document.getElementById('add-email-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const email = document.getElementById('new-email').value.trim().toLowerCase();

      if (!email) {
        document.getElementById('add-email-error').textContent = 'Email is required';
        return;
      }

      state.newEmail = email;
      document.querySelectorAll('.new-email-display').forEach(el => el.textContent = email);

      showScreen('loading');

      try {
        // A primary-IdP email is proven via its own IdP (the device-authorization
        // popup), not SMTP. Detect it first — otherwise a primary email would
        // wrongly get an emailed code. Only genuine secondary emails fall
        // through to SMTP staging.
        const addressInfo = await checkEmail(email);
        if (addressInfo.type === 'primary') {
          state.email = email;
          document.querySelectorAll('.email-display').forEach(el => el.textContent = email);
          await handlePrimaryIdP(email, addressInfo);
          return;
        }

        // A handle identity is proven at the bridge, not by mailed code —
        // the same claim hop attaches it to the signed-in account, because
        // complete_handle_claim lands on the session when one exists
        // (browserid-ng-xcy6).
        if (addressInfo.proof === 'atproto') {
          await handleAtprotoClaim(email, addressInfo);
          return;
        }

        // Same for a Google-hosted mailbox (browserid-ng-qer8): the OIDC
        // callback attaches to the signed-in session when one exists.
        if (addressInfo.proof === 'oidc') {
          await handleOidcClaim(email, addressInfo);
          return;
        }

        await apiCall(API.stageEmail, 'POST', { email });
        showScreen('addEmailVerify');
      } catch (e) {
        showScreen('addEmail');
        document.getElementById('add-email-error').textContent = e.message;
      }
    });

    // Add email verification form
    document.getElementById('add-email-verify-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const code = document.getElementById('add-email-code').value.trim();

      if (!code || code.length !== 6) {
        document.getElementById('add-email-verify-error').textContent = 'Please enter the 6-digit code';
        return;
      }

      showScreen('loading');

      try {
        await apiCall(API.completeEmailAddition, 'POST', { email: state.newEmail, token: code });
        // Email added successfully - use it to sign in
        state.email = state.newEmail;
        // First SMTP address on a passwordless account: the add code just
        // verified is the ONE roundtrip — chain straight into choosing a
        // password on the session instead of mailing a second code (iudv).
        // The roster needs an admitted session (bean 160l); a session that
        // only re-verified the address it proved reads the state instead.
        let hasPassword = true;
        try { hasPassword = (await apiCall(API.listEmails)).has_password !== false; }
        catch (e) {
          try { hasPassword = (await checkEmail(state.email)).state !== 'transition_no_password'; }
          catch (e2) { /* assume a password: the step-up asks if not */ }
        }
        if (!hasPassword) {
          document.querySelectorAll('.email-display').forEach(el => el.textContent = state.email);
          showScreen('setPassword');
          return;
        }
        await completeSignIn(state.email);
      } catch (e) {
        showScreen('addEmailVerify');
        document.getElementById('add-email-verify-error').textContent = e.message;
      }
    });

    // Continue to primary IdP button (for secondary->primary transition)
    document.getElementById('continue-to-primary').addEventListener('click', async () => {
      showScreen('loading');

      try {
        const addressInfo = state.pendingAddressInfo || await checkEmail(state.email);

        if (addressInfo.type === 'primary' || addressInfo.device_auth) {
          await handlePrimaryIdP(state.email, addressInfo);
        } else {
          showError('This email is no longer a primary IdP');
        }
      } catch (e) {
        showError('Failed to connect to email provider: ' + e.message);
      }
    });

    // Tap-to-continue: open the primary-IdP popup from a real user gesture
    // (used when the earlier auto-open was blocked, e.g. on mobile).
    document.getElementById('continue-primary-auth').addEventListener('click', async () => {
      const p = state.pendingPrimary;
      if (!p) return showScreen('email');
      state.pendingPrimary = null;
      try {
        const certs = await primaryPopupFlow(p.email, p.info.device_auth, p.keys, p.holder, /* hold */ !p.holder, p.parentProof || null);
        let pair = await finishPrimaryCerts(p.email, p.keys, certs);
        await ensureBrokerSession(p.email, pair, p.email.split('@')[1], p.info.access_mint);
        pair = await reconcileBrowserHolder(p.email, p.email.split('@')[1], p.keys, certs, pair, p.info.access_mint, p.info.device_auth);
        await finishSignIn(p.email, pair, p.email.split('@')[1], p.info.access_mint);
      } catch (err) {
        if (err && err.popupBlocked) {
          showError('Could not open the sign-in window. Please allow popups for this site and try again.');
        } else {
          primaryHopFailed(p.email, err.message || String(err));
        }
      }
    });

    // Tap-to-continue for a blocked claim popup (atproto browserid-ng-xcy6,
    // OIDC browserid-ng-qer8): same shape as the primary one — re-run from a
    // real user gesture.
    document.getElementById('continue-handle-claim').addEventListener('click', async () => {
      const p = state.pendingClaim;
      if (!p) return showScreen('email');
      state.pendingClaim = null;
      if (p.kind === 'oidc') await handleOidcClaim(p.email, p.info);
      else await handleAtprotoClaim(p.email, p.info);
    });

    // Back to pick email buttons
    document.querySelectorAll('.back-to-pick').forEach(btn => {
      btn.addEventListener('click', async () => {
        // Refresh email list and go back to pick screen
        try {
          const emailsResponse = await apiCall(API.listEmails);
          state.emails = emailsResponse.emails || [];
          state.derived = derivedMapFromResponse(emailsResponse);
          populateEmailList(state.emails);
        } catch (e) {
          // Keep existing list
        }
        showScreen('pickEmail');
      });
    });

    // Back buttons
    document.querySelectorAll('.back').forEach(btn => {
      btn.addEventListener('click', () => {
        state.resetUnderProof = false;
        showScreen('email');
      });
    });

    // Cancel buttons
    document.querySelectorAll('.cancel').forEach(btn => {
      btn.addEventListener('click', () => {
        sendCancel();
      });
    });

    // Try again button
    document.querySelector('.try-again').addEventListener('click', () => {
      // Back to where the person can choose again: the chooser when the
      // account's identities are known, else the typed-email screen.
      if (state.emails && state.emails.length) { populateEmailList(state.emails); showScreen('pickEmail'); }
      else showScreen('email');
    });

    // SBO signing consent: Allow grants this origin the typed-signing
    // capability; Not now returns the presentation without granting (login
    // still succeeds).
    function finishAfterConsent() {
      const presentation = state.pendingPresentation;
      state.pendingPresentation = null;
      showScreen('success');
      setTimeout(() => {
        sendResponse(buildResponse(presentation));
      }, 1000);
    }
    // Managed-identity disclosure: Continue resumes the sign-in (the flow is
    // awaiting the promise inside storeDevicePair); Cancel aborts the flow and
    // returns control to the RP as a user cancellation.
    document.getElementById('takeover-move').addEventListener('click', () => {
      const p = takeoverPending; takeoverPending = null;
      showScreen('loading', 'Moving…');
      if (p) p.resolve(true);
    });
    document.getElementById('enrol-password-form').addEventListener('submit', (e) => {
      e.preventDefault();
      if (enrolPending && enrolPending.password) enrolPending.password(document.getElementById('enrol-password').value);
    });
    document.getElementById('enrol-other').addEventListener('click', (e) => {
      e.preventDefault();
      document.getElementById('enrol-password-form').hidden = false;
      document.getElementById('enrol-other').parentElement.hidden = true;
      document.getElementById('enrol-password').focus();
    });
    document.getElementById('enrol-forgot').addEventListener('click', (e) => {
      e.preventDefault();
      if (enrolPending && enrolPending.reset) enrolPending.reset();
    });
    document.getElementById('enrol-cancel').addEventListener('click', () => {
      if (enrolPending) enrolPending.cancel();
    });
    document.getElementById('enrol-not-mine').addEventListener('click', (e) => {
      e.preventDefault();
      const em = screens.newAccount.querySelector('.email-display');
      const src = screens.enrol.querySelector('.email-display');
      if (em && src) em.textContent = src.textContent;
      showScreen('newAccount');
    });
    document.getElementById('new-account-back').addEventListener('click', () => showScreen('enrol'));
    document.getElementById('new-account-go').addEventListener('click', () => {
      showScreen('loading', 'Setting up your account...');
      if (enrolPending) enrolPending.newAccount();
    });
    document.getElementById('prove-skip').addEventListener('click', () => {
      const p = provePending; provePending = null;
      showScreen('loading', 'Finishing sign-in...');
      if (p) p.resolve(false);
    });
    document.getElementById('takeover-cancel').addEventListener('click', () => {
      const p = takeoverPending; takeoverPending = null;
      showScreen('loading', 'Signing in…');
      if (p) p.resolve(false);
    });
    document.getElementById('managed-consent-continue').addEventListener('click', () => {
      const p = managedConsentPending;
      managedConsentPending = null;
      showScreen('loading', 'Signing in…');
      if (p) p.resolve();
    });
    document.getElementById('managed-consent-cancel').addEventListener('click', () => {
      const p = managedConsentPending;
      managedConsentPending = null;
      if (p) p.reject(new Error('managed identity declined'));
      sendCancel();
    });

    document.getElementById('sbo-consent-allow').addEventListener('click', async () => {
      showScreen('loading', 'Recording your approval…');
      if (state.kind === 'warrant') {
        let out;
        try {
          out = await grantRecords(state.request.grants);
        } catch (e) {
          showError('Could not record the grant: ' + ((e && e.message) || e));
          return;
        }
        const presentation = state.pendingPresentation;
        state.pendingPresentation = null;
        showScreen('success');
        setTimeout(() => {
          sendResponse({ warrants: out.warrants, config_cert: out.config_cert, email: state.email, presentation });
        }, 600);
        return;
      }
      try {
        await grantSigningRecords();
      } catch (e) {
        showError('Could not record the signing grant: ' + ((e && e.message) || e));
        return;
      }
      finishAfterConsent();
    });
    document.getElementById('sbo-consent-deny').addEventListener('click', () => {
      if (state.kind === 'warrant') {
        state.pendingPresentation = null;
        sendResponse({ error: 'denied', email: state.email });
        return;
      }
      finishAfterConsent();
    });

    // Handle messages from parent
    window.addEventListener('message', (e) => {
      if (e.data && e.data.type === 'browserid:request') {
        state.origin = e.origin;
        readRequest(e.data.params);
        document.querySelectorAll('.rp-name').forEach(el => {
          el.textContent = new URL(e.origin).hostname;
        });
        init();
      }
    });
  }

  // Build the subordinate -> parent map from a list_emails response (mingo-cm8z).
  function derivedMapFromResponse(resp) {
    const map = {};
    (resp && resp.derived || []).forEach(d => { map[d.email] = d.parent_email; });
    return map;
  }

  // Remembered-account cache (v2nb): the email list shown when the broker
  // session has EXPIRED (never after an explicit sign-out — /account signout
  // clears it). Only addresses — never a credential; selecting one still runs
  // its full provenance re-auth. Expires with the session horizon.
  const REMEMBERED_KEY = 'browserid:remembered';
  const REMEMBERED_TTL_MS = 30 * 24 * 3600 * 1000;
  function rememberAccountEmails(resp) {
    try {
      localStorage.setItem(REMEMBERED_KEY, JSON.stringify({
        ts: Date.now(),
        emails: resp.emails || [],
        agents: resp.agents || [],
        derived: resp.derived || []
      }));
    } catch (e) { /* private mode */ }
  }
  function recallAccountEmails() {
    try {
      const raw = localStorage.getItem(REMEMBERED_KEY);
      if (!raw) return null;
      const data = JSON.parse(raw);
      if (!data.ts || (Date.now() - data.ts) > REMEMBERED_TTL_MS) {
        localStorage.removeItem(REMEMBERED_KEY);
        return null;
      }
      return data;
    } catch (e) {
      return null;
    }
  }

  // Escape a value for safe interpolation into innerHTML.
  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, c => (
      { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
    ));
  }

  // Populate the picker — ALL of the account's identities, whether or not this
  // browser holds device certs for them (issuance happens on selection).
  // USER addresses go in the primary radio card; AGENT identities go in the
  // collapsed section below (display name first, mono address second; the
  // selected agent row explains the site will see it's an agent). One radio
  // group (`selected-email`) spans both lists. Derived/subordinate identities
  // (mingo-cm8z) get a sub-label naming the parent they sign in through.
  function populateEmailList(emails) {
    const list = document.getElementById('email-list');
    list.innerHTML = '';
    const agents = state.agents || [];
    const userEmails = emails.filter(e => !agents.includes(e));
    const agentEmails = emails.filter(e => agents.includes(e));

    userEmails.forEach((emailStr, index) => {
      const parent = state.derived[emailStr];
      const li = document.createElement('li');
      if (parent) li.className = 'derived';
      const safeEmail = escapeHtml(emailStr);
      const sub = parent
        ? `<span class="email-sub">signs in via ${escapeHtml(parent)}</span>`
        : '';
      li.innerHTML = `
        <label>
          <input type="radio" name="selected-email" value="${safeEmail}" ${index === 0 ? 'checked' : ''}>
          <span class="email-text">${safeEmail}${sub}</span>
        </label>
      `;
      list.appendChild(li);
    });

    const section = document.getElementById('agents-section');
    const agentList = document.getElementById('agent-list');
    if (section && agentList) {
      agentList.innerHTML = '';
      section.hidden = agentEmails.length === 0;
      const count = document.getElementById('agents-count');
      if (count) count.textContent = '· ' + agentEmails.length;
      agentEmails.forEach((emailStr, index) => {
        const safeEmail = escapeHtml(emailStr);
        const name = state.publicNames[emailStr] || emailStr.slice(0, emailStr.indexOf('@'));
        const li = document.createElement('li');
        li.innerHTML = `
          <label>
            <input type="radio" name="selected-email" value="${safeEmail}" ${!userEmails.length && index === 0 ? 'checked' : ''}>
            <span class="agent-main">
              <span>${escapeHtml(name)} <span class="agent-addr">${safeEmail}</span></span>
              <span class="agent-note">the site will see it's an agent acting for you</span>
            </span>
          </label>
        `;
        agentList.appendChild(li);
      });
    }
  }

  // Initialize
  async function init() {
    // Drop any classic-era client state (old identity-cert store, legacy key
    // blobs) — the device store is the only keystore now.
    try { await Keystore.purgeLegacy(); } catch (e) { console.warn('keystore purge:', e); }
    // Keystore hygiene, local pass (y9vr): drop expired/unparseable pairs
    // before ANY flow consults the cache. No network; runs every load.
    try { await Keystore.healthLocal(); } catch (e) { /* hygiene only */ }
    // Retired pre-M9 SBO grant booleans grant nothing — clear them out.
    wipeLegacySboBooleans();
    // Request kinds (spec §7.3). `signature` needs no sign-in: the stored
    // record names the identity. `warrant` rides the sign-in flow to learn
    // who signs, then branches at returnPresentation.
    if (state.kind === 'signature') return runSignature();
    if (['login', 'warrant', 'admission', 'provision'].indexOf(state.kind) === -1) {
      return sendResponse({ error: 'unsupported_kind', kind: state.kind });
    }
    if (state.kind === 'warrant' && !state.request) {
      return sendResponse({ error: 'bad_request', message: 'warrant needs { grants: [{ audience, scopes }] }' });
    }
    if ((state.kind === 'admission' || state.kind === 'provision') &&
        !(state.request && typeof state.request.code === 'string' && state.request.code)) {
      return sendResponse({ error: 'bad_request', message: state.kind + ' needs { code }' });
    }
    // Learn this broker's own issuer domain (its fallback-IdP identity) so the
    // acceptedFallbacks gate (spec §8.1) works on every entry path, including
    // the provisionEmail fast-path below.
    try { state.brokerDomain = (await apiCall(API.sessionContext)).domain || state.brokerDomain; } catch {}

    // If the RP asked to provision/sign in a SPECIFIC identity, skip the chooser
    // entirely and drive that identity straight through.
    if (state.provisionEmail) {
      showScreen('loading');
      handleEmailChosen(state.provisionEmail);
      return;
    }
    // A caller (e.g. /account) pre-filled the email → skip the email screen and
    // drive that identity straight through, instead of re-prompting.
    if (state.loginHint) {
      showScreen('loading');
      handleEmailChosen(state.loginHint);
      return;
    }
    try {
      // Check if already authenticated
      const session = await apiCall(API.sessionContext);

      // The account's address list is the registry's to show (Dan,
      // 2026-09-15; bean 160l): the broker answers it only to a session
      // bound to this browser's login key for the account. A browser that
      // holds the key but whose session is not yet bound (a sign-in that
      // ended between the two) binds it here, silently, by the stored key;
      // any other browser gets the cold entry screen even on a live issuer
      // session, and nothing is remembered. The session itself stays: the
      // flows that run off it (set a first password, re-prove an address)
      // still need it once the person names an address.
      let admitted = !!session.admitted;
      if (session.authenticated && !admitted && session.account) {
        try {
          Registry.configureKeyless({ account: session.account });
          admitted = await Registry.admitSession({ storedOnly: true });
        } catch (e) { admitted = false; }
      }
      if (session.authenticated && !admitted) {
        try { localStorage.removeItem(REMEMBERED_KEY); } catch (e) { }
        showScreen('email');
        return;
      }

      if (session.authenticated) {
        // Get user's emails
        const emailsResponse = await apiCall(API.listEmails);
        state.emails = emailsResponse.emails || [];
        state.derived = derivedMapFromResponse(emailsResponse);
        state.agents = emailsResponse.agents || [];
        state.publicNames = {};
        (emailsResponse.public_names || []).forEach(p => { state.publicNames[p.email] = p.public_name; });
        rememberAccountEmails(emailsResponse);

        // Keystore hygiene moved to the token lane (71vt): it runs after an
        // identity is selected and its pair configured (keystoreHygiene() in
        // buildPresentation) — stash the proof classes it diffs against.
        state.proofs = emailsResponse.proofs || [];

        if (state.emails.length >= 1) {
          // Show email picker - even with one email, let user confirm or add another
          populateEmailList(state.emails);
          showScreen('pickEmail');
        } else {
          // No emails (shouldn't happen), show email entry
          showScreen('email');
        }
      } else {
        // Expired session (v2nb): offer the remembered chooser from the local
        // cache — selecting an address runs its provenance re-auth (primary
        // hop / bridge claim / password) before anything signs in. An
        // EXPLICIT sign-out cleared this cache, so this is the
        // expired-not-signed-out case only.
        const remembered = recallAccountEmails();
        if (remembered && (remembered.emails || []).length) {
          state.coldChooser = true;
          state.emails = remembered.emails;
          state.derived = derivedMapFromResponse(remembered);
          state.agents = remembered.agents || [];
          populateEmailList(state.emails);
          showScreen('pickEmail');
        } else {
          // Not authenticated, show email entry
          showScreen('email');
        }
      }
    } catch (e) {
      showScreen('email');
    }
  }

  // Setup and start
  setupEventHandlers();

  const params = new URLSearchParams(window.location.search);

  if (params.get('resume') === 'oidc_claim') {
    // Returning from the Google claim hop (browserid-ng-qer8).
    resumeOidcClaim();
  } else if (params.get('resume') === 'device_auth') {
    // Returning from the same-tab primary hop (redirect mode).
    resumeDeviceAuth();
  } else if (params.get('resume') === 'handle_claim') {
    // Returning from the bridge's handle-claim hop (browserid-ng-xcy6).
    resumeHandleClaim();
  } else if (params.get('rp_redirect') === '1') {
    // Full-page redirect mode: the RP's include.js navigated here because the
    // popup failed (Arc detaches popups; blockers). The response goes back by
    // navigation, so the return address MUST belong to the requesting origin —
    // in the popup flow postMessage's targetOrigin enforces this; here we must:
    // otherwise a crafted link could deliver a presentation minted for the
    // victim RP's audience to an attacker's page.
    const rpOrigin = params.get('rp_origin') || '';
    const returnTo = params.get('return_to') || '';
    let returnOk = false;
    try { returnOk = !!rpOrigin && new URL(returnTo).origin === rpOrigin; } catch (e) { /* invalid */ }
    if (!returnOk) {
      showError('Invalid sign-in link: the return address does not belong to the requesting site.');
    } else {
      state.origin = rpOrigin;
      state.redirect = { returnTo, state: params.get('state') || '' };
      let opts = {};
      try { opts = b64urlParse(params.get('params') || '') || {}; } catch (e) { /* defaults */ }
      state.sboSign = normalizeSboSign(opts.sboSign);
      state.provisionEmail = opts.provisionEmail || null;
      state.parentHint = (typeof opts.parent === 'string' && /^[^@\s]+@[^@\s]+$/.test(opts.parent)) ? opts.parent.toLowerCase() : null;
      state.loginHint = params.get('login_hint') || null;
      state.acceptedFallbacks = normalizeAcceptedFallbacks(opts.acceptedFallbacks);
      maybeShowFedcmOptin(!!opts.fedcm);
      document.querySelectorAll('.rp-name').forEach(el => {
        el.textContent = new URL(rpOrigin).hostname;
      });
      init();
    }
  } else if (params.get('origin')) {
    // Direct link with ?origin= (dev / debugging).
    const origin = params.get('origin');
    state.origin = origin;
    // Dev lane's grant request: ?sbo_request=<b64url {audiences, scopes}>.
    // The URL-declared origin is not browser-verified here, but a forged
    // request buys only consent spam: the minted record's requester entry
    // names the DISPLAYED origin, which is the only origin that can ever
    // exercise it at the signer (spec §7.5 bounded stakes).
    state.sboSign = false;
    const sboReq = params.get('sbo_request');
    if (sboReq) {
      try {
        state.sboSign = normalizeSboSign(JSON.parse(
          atob(sboReq.replace(/-/g, '+').replace(/_/g, '/'))));
      } catch (e) { /* malformed ⇒ no request */ }
    }
    state.provisionEmail = params.get('provision_email');
    state.acceptedFallbacks = normalizeAcceptedFallbacks(
      params.get('accepted_fallbacks') ? params.get('accepted_fallbacks').split(',') : null);
    // Dev lane's request kind: ?request=<b64url {kind, ...args}>.
    const devReq = params.get('request');
    if (devReq) {
      try {
        const r = JSON.parse(atob(devReq.replace(/-/g, '+').replace(/_/g, '/')));
        readRequest({ kind: r.kind, request: r, sboSign: false,
          acceptedFallbacks: state.acceptedFallbacks });
      } catch (e) { /* malformed ⇒ login */ }
    }
    document.querySelectorAll('.rp-name').forEach(el => {
      el.textContent = new URL(origin).hostname;
    });
    init();
  }

  // WinChan protocol for include.js
  let winchanBroken = false;
  if (typeof WinChan !== 'undefined' && WinChan.onOpen) {
    try {
      WinChan.onOpen(function(origin, args, cb) {
        if (args && args.params) {
          state.origin = origin;
          readRequest(args.params);
          state.winchanCallback = cb;
          // FedCM opt-in: include.js sets this when the browser supports FedCM.
          maybeShowFedcmOptin(!!args.params.fedcm);
          document.querySelectorAll('.rp-name').forEach(el => {
            el.textContent = new URL(origin).hostname;
          });
          init();
        }
      });
    } catch (e) {
      // Thrown when this window has NO OPENER (e.g. a browser converted the
      // popup into a detached tab, or the page was opened directly). The RP's
      // request can never arrive, so don't sit on "Loading..." forever.
      winchanBroken = true;
      console.log('WinChan not available:', e.message || e);
    }
  }

  // Fail loudly instead of hanging: if no sign-in request has arrived shortly
  // after load (no ?origin= params and no WinChan message — opener severed,
  // popup turned into a tab, or a stale/refreshed dialog window), tell the
  // user what to do rather than spin forever.
  setTimeout(function () {
    if (state.origin) return; // a request arrived — normal operation
    if (params.get('resume')) return; // a resume page never receives an RP request
    if (screens.error.classList.contains('active')) return; // a specific error is already showing
    const hint = winchanBroken || !window.opener
      ? 'This sign-in window lost its connection to the site that opened it ' +
        '(some browsers, e.g. Arc, detach popups into tabs). Close this ' +
        'window, go back to the site, and click sign in again — and if it ' +
        'keeps happening, allow popups for the site.'
      : 'The site that opened this window never sent a sign-in request. ' +
        'Close this window and click sign in again.';
    showError(hint);
  }, 3000);
})();
