---
# browserid-ng-i7ym
title: A mailed code enrols a new browser whenever it meets the account's rule, password or not
status: completed
type: bug
created_at: 2026-12-09T05:51:07Z
updated_at: 2026-12-09T05:51:07Z
---

Dan, 2026-12-09, after a staging test: a one-address account with a password sent a new browser to the add-this-device screen after the mailed code. The rule from 2026-12-07 (zjyw) refused to open any password account on the mailbox alone, against the enrolment ruling (a password is one way to add a device, never a requirement), and it protected nothing since the reset needs only the same code.

## Summary of Changes

- complete_mailbox_code: dropped the no-password condition; the proof enrols when it meets the add-a-device rule.
- fallback-idp-api-v1 spec text updated.
- Broker tests: one-address password account is enrolled by the proof; add-device tests use two-address accounts.
- Browser tests: new twoAddressAccount/addSecondAddress helpers; two positive tests added; the two reset-from-the-code tests removed, since that path is no longer reachable on a one-address account (the page code for it remains, reachable only when the reset must wait for another address).
