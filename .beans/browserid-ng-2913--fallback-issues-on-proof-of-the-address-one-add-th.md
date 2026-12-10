---
# browserid-ng-2913
title: Fallback issues on proof of the address; one add-this-browser step, in the dialog
status: completed
type: task
priority: normal
created_at: 2026-12-09T17:49:39Z
updated_at: 2026-12-09T19:29:33Z
parent: browserid-ng-wmcl
---

Decided with Dan 2026-12-09: the fallback issues certs for an address on proof of the address (mailed code, Google, Bluesky alike), like any other issuer. The account's add-a-device rule governs enrolment only. The dialog still waits until the browser is enrolled before signing in (UX, not a security boundary).

- [x] Broker: a mailed code always issues for the address (7-day cert when the proof is short of the account rule; no enrolment token then)
- [x] Broker: Google sign-in no longer gated on the account rule
- [x] Broker: reset from a Google-proved session; registry_login_hints says whether the account has a password
- [x] Broker: session_admit ends a leftover identity session of another account (after "Not your account?") instead of failing the sign-in
- [x] Sign-in page: its add-this-browser screen removed; reset=1 mode for the dialog's "Forgot your password?"
- [x] Dialog: its screen is the only one (password hidden when the account has none; forgot-password hands off to the page)
- [x] Spec fallback-idp-api-v1 §3.2
- [x] Tests: broker 479 pass; browser suite 154 pass
- [x] Delete mailbox_admit and mailbox_transfer (nothing calls them; the dialog moves an address through the registry)
- [x] wmcl slice 6 list of older endpoints: auth_with_presentation, set_parent and record_device_cert deleted 2026-12-10 (no callers); browser_holder stays, the authorize and consent pages read it
- [x] Native wallets: checked, they never used the page's screen. With no enrolment token the desktop wallet opens the registry's login page (password, approval code, identity proofs)

Notes: the config cert keeps the local+*@domain wildcard for a not-enrolled device; restricting it would do nothing, since core §4.6 lets a config cert for user@d vouch for user+tag@d anyway. Whoever proves an address can therefore sign warrants for its +tag agent identities without being on the account.

## 2026-12-09 follow-up
- Cert for a browser not on the account lasts 24 hours (Dan), was 7 days.
- Flaky browser suite: the local broker was asking the production Bluesky bridge about test domains; turned off for the suite, CI and release-check.
- Skipped browser tests: 14 tested code that no longer exists and were deleted; the cross-origin popup test only had a stale verify call and runs again.

## Summary of Changes

The fallback issues certs for an address on proof of the address alone (mailed code, Google, Bluesky). A browser that is not on the account gets a 24-hour cert and no enrolment token; adding the browser is the registry's step, shown once, in the dialog. The sign-in page lost its own add-this-browser screen and gained a reset mode for the dialog's "Forgot your password?". mailbox_admit, mailbox_transfer, auth_with_presentation, set_parent and record_device_cert are deleted. Spec: fallback-idp-api-v1 §3.2. Promoted to production 2026-12-09 at 26485bc, except the last three deletions.
