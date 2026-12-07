---
# browserid-ng-zjyw
title: 'Sign-in dialog: new users meet a password screen they cannot pass'
status: todo
type: bug
priority: high
created_at: 2026-12-07T15:01:55Z
updated_at: 2026-12-07T21:35:49Z
---

Dan, 2026-12-07 (found on the v2 rehearsal broker, not caused by v2): signing in with an address the broker has never seen shows 'Enter your password'. He expected to be asked to make an account, prove the email, or go to his IdP, and tried saved passwords instead. 'Email me a code' is a small link under the field. Unacceptable; fix right after v2 ships (Dan's call: after, not before).

Cause: the M7 enumeration hardening. address_info no longer says whether an account exists, so dialog.js falls through to showPasswordScreen({ optimistic: true }) for every cold address ('enumeration-safe optimistic screen').

Second cause in Dan's case: sandmill.org published only a v1 record, so the v2 broker did not treat it as an issuer and never sent him to his IdP. After cutover a primary domain with a v2 record goes to its IdP; check that path too.

- [ ] Design pass on the cold screen (e.g. code-first for unknown addresses, or password and code as equal choices) without restoring the enumeration oracle
- [ ] Copy that covers a new user
- [ ] e2e for a never-seen address
- [ ] Check the primary-IdP path for a v2 issuer domain

## Design discussion 2026-12-07 (Dan)

Direction: code first for a cold plain-mailbox address, no oracle. Dan's point: an account holds several independently proven addresses and people gain or lose mailboxes, so a mailed code alone must not decide 'same person'. After the code: approve this browser from another device, or enter the password, or (escape hatch) take the address to a new account. A mitigated oracle is acceptable to Dan as a fallback but should not be needed.

Checked in the code:

- The screens exist: `enrol-screen` (approval code from a signed-in device, 'Other ways' -> password, another address as a hint) and `new-account-screen` ('Not your account?' -> transfer the address to a new account, registry-api-v1 §4.1 rule 1). dialog.js `enrolStep`.
- They are reached only after the address is proven by a device cert: Google (oidc), Bluesky (atproto), a domain's own IdP. Existence is resolved server-side after the proof (kts0).
- A plain mailbox has no such proof. Its only ways in are the account password (fallback issuer page) and the sign-in code lane (routes/signin_code.rs), which asks for a NEW password before mailing the code and then creates the account or runs a full reset (other addresses unverified, sessions and login keys ended; more proofs wanted when the account has 2+ identities).

So the flow Dan describes is implemented for bridge-proven addresses and missing for mailed codes. Proposed: make the mailed code a proof like the bridges (issue the device pair for the address on a correct code, no password chosen), then the same post-proof steps: new address -> new account; existing account -> enrol screen with the transfer hatch. The existing pick-a-password code lane stays as 'forgot password' only.

To settle: password for accounts made this way (optional, later, as bridge-made accounts?); a single-address account with no other device and no password (falls to reset or transfer); native client parity (/api/v1); code typed in the dialog vs a link in the mail.
