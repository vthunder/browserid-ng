---
# browserid-ng-luwi
title: Sign-in dialog honours the site's email hint (popup and redirect)
status: completed
type: bug
created_at: 2026-12-13T13:05:05Z
updated_at: 2026-12-13T13:05:05Z
---

request('login', { email }) passed the address to the dialog, which ignored it in the popup (only the redirect lane's login_hint was read), so the chooser always showed. Found by Dan on Dulybound's sign-in page, 2026-12-13.

- [x] dialog.js readRequest takes p.email as loginHint (login kind only); redirect lane reads params.email too
- [x] include.js forwards email in redirect mode
- [x] e2e: login-email-hint.spec.ts (fails without the fix)

## Summary of Changes

See the checklist.
