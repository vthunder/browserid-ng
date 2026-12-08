---
# browserid-ng-fj25
title: A second sign-in code is refused while an earlier unused one is pending
status: completed
type: bug
priority: high
created_at: 2026-12-08T17:32:24Z
updated_at: 2026-12-08T17:32:24Z
---

Found on staging 2026-12-08 while making the check script read codes from the log. Requesting a code, not using it, and requesting another (after the resend wait, within 15 minutes) left both pending; the store returned the earlier one, so the new code was answered 'Invalid verification code' (or 'expired' once the old one aged out). Five wrong tries burned the OLD record, after which the new code worked. Affects every mailed-code lane (sign-in code, mailbox proof, add email, reset) and is in production until the next promote. More visible since sign-in went code first (zjyw).

## Summary of Changes

create_pending replaces any earlier pending of the same kind for the address (both stores), and the SQLite lookup takes the newest. Test a_newer_code_replaces_the_earlier_one covers both stores. Tests ran on the in-memory store with one code per address, which is why this was not seen.
