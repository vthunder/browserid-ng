---
# browserid-ng-eepj
title: A code-only account must choose a password before it can approve an agent
status: completed
type: bug
priority: normal
created_at: 2026-12-08T15:55:34Z
updated_at: 2026-12-08T22:04:17Z
parent: browserid-ng-71vt
---

Seen on staging 2026-12-08: a user who signed up with a mailed code alone (no password) joins a mingo community; the approval dialog (/authorize?code=apr_...) first shows 'Choose a password' (set-password-screen) and only then the approval. Decide whether approvals should need a password for such accounts, or whether the fresh mailbox proof / this enrolled device is enough. Found by scripts/v2-rehearsal/mingo-post.mjs, which now passes the step.

## Summary of Changes

Not an approval rule: the dialog sent any session-owned, password-less plain-mailbox address to 'Choose a password' (the older iudv route), so a code-only account met it on every second request from the same browser, approvals included. Now a browser that already holds certs for the address signs in on them (as a bridged address does); the set-password screen stays for a session that owns the address but has no certs here. The server rules are unchanged: the mint still goes through the device's own key and the account's rule.

- browserid-broker/static/dialog.js: handleNoPasswordTransition
- e2e-tests/tests/new-user-signup.spec.ts: 'an account made with a code signs in again here without choosing a password' (fails without the fix)

## Reopened 2026-12-08

The dialog fix (7110d51) removed the 'Choose a password' screen for an enrolled browser, but that screen was what made the session Full. A code-only account now reaches the approval card and Approve answers 401 'password required' (agent mint rule, audit Q6; run on the local broker). Staging only; not promoted.

Root cause: every web page asks for certs with the cookie, and the cookie path reads only the session level, never the login key's enrolment or the account's mint rule. Same cause behind: adding a second mailbox address, and renewing certs after 90 days (both read from code, not run).

- [ ] Dan to choose: an admitted session issues on its key's standing (recommended), or move the pages to the login-key path. Either revises Q6.
- [ ] Do not promote the broker until this is settled.

## Resolved 2026-12-08

Dan chose the enrolment model (71vt). Step 1 there makes an enrolled browser issue mailbox and agent certs with no password, so a code-only account approves an agent directly. Tests: Rust (mint_chokepoint_test, audit_2026_11_w5_7), e2e 'an account made with a mailed code approves an agent with no password'. Remaining cases (second mailbox address still shows 'Choose a password' in the dialog) are tracked in 71vt steps 2-4.

- [x] Dan chose
- [x] Safe to promote once staged green
