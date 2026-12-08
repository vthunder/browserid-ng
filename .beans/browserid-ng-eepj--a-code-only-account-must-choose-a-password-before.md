---
# browserid-ng-eepj
title: A code-only account must choose a password before it can approve an agent
status: completed
type: bug
priority: normal
created_at: 2026-12-08T15:55:34Z
updated_at: 2026-12-08T20:53:36Z
---

Seen on staging 2026-12-08: a user who signed up with a mailed code alone (no password) joins a mingo community; the approval dialog (/authorize?code=apr_...) first shows 'Choose a password' (set-password-screen) and only then the approval. Decide whether approvals should need a password for such accounts, or whether the fresh mailbox proof / this enrolled device is enough. Found by scripts/v2-rehearsal/mingo-post.mjs, which now passes the step.

## Summary of Changes

Not an approval rule: the dialog sent any session-owned, password-less plain-mailbox address to 'Choose a password' (the older iudv route), so a code-only account met it on every second request from the same browser, approvals included. Now a browser that already holds certs for the address signs in on them (as a bridged address does); the set-password screen stays for a session that owns the address but has no certs here. The server rules are unchanged: the mint still goes through the device's own key and the account's rule.

- browserid-broker/static/dialog.js: handleNoPasswordTransition
- e2e-tests/tests/new-user-signup.spec.ts: 'an account made with a code signs in again here without choosing a password' (fails without the fix)
