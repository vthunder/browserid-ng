---
# browserid-ng-swza
title: Account page loops back to sign-in for an address from another issuer (primary)
status: completed
type: bug
priority: high
created_at: 2026-12-20T09:18:49Z
updated_at: 2026-12-20T09:37:39Z
---

Dan, 2026-12-20: signing in at browserid.me/account as danmills@sandmill.org (a hosted primary) succeeds and lands back on the sign-in screen, every time.

Cause: commit e635549 (2026-12-10, wmcl slice 6) removed /wsapi/auth_with_presentation, the only call that gave the issuer's cookie session to a sign-in whose address another issuer proves. The dialog enrols the login key and attaches the certs, then session_admit finds no cookie session (401, read as 'nothing to admit'), and /account, which needs the cookie session, shows the sign-in form again. Mailbox, Google and password sign-ins are not affected: those open a cookie session on the way.

Fix: a browser whose login key is live on the account is signed in (wmcl). /account, finding no cookie session, asks session_admit to open one under the stored login key (body {"open":true}): an identity session (no password proven, no address proved) on the key's account, bound to that key.

- [x] session_admit opens a session when asked and none exists; Rust test
- [x] registry client: admitSession({open}); /account boot uses it
- [x] e2e: a browser with a live login key and no cookie opens /account without signing in again
- [x] push; staged; checked on id-staging

## Summary of Changes

- session_admit: with {"open": true} and no cookie session, opens an identity session (Lightweight, no address proved) on the login key's account, bound to the key. Without it, behaviour is as before (401). Another account's full session is still refused and left alone.
- registry-session.js: admitSession({open}). account.html: at boot, with no cookie session, asks under the stored login key before showing the sign-in form.
- Tests: session_admission_test a_live_login_key_opens_a_session_when_asked; e2e 'a browser whose login key is live opens the account page with no cookie session' (fails on the old broker, passes on the new). Whole workspace and all 153 e2e pass.
- Staged by release run 50607540661 (05072e6). id-staging serves the new page; session_admit answers 403 to an unsigned open and 401 to a plain call.
- Not run: the real case, an address from another issuer, in a browser. Local tests have DNS discovery off, and staging has no primary address I can sign in with. The test above reaches the same state (live key, no cookie).
- Production still has the loop until the broker is promoted (Dan's call).
