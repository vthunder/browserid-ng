---
# browserid-ng-zjyw
title: 'Sign-in dialog: new users meet a password screen they cannot pass'
status: in-progress
type: bug
priority: high
created_at: 2026-12-07T15:01:55Z
updated_at: 2026-12-07T23:37:45Z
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

## Investigation 2026-12-07: passwords and the native client

Dan: optional password preferred if the design does not assume one; stuck user resets or transfers; a typed code is fine.

Passwords: accounts without one are already normal (create_user_no_password in the Google, Bluesky, primary and registry lanes; the enrol rule is password | approval | proofs min(2, identities); a named state for a passwordless mailbox account). A password-backed account refuses a bare address proof with PasswordRequired (oidc.rs), which the mailed code should mirror by landing on the add-this-browser step.

Native wallet (Electron, wallet/src/bootstrap.js, registry.js): one native screen (the email prompt). Everything else is two broker pages in an embedded window: /device-authorize (certs; password, live-session confirm, bridge popup, stale re-check; no way in for an unknown address) then /registry-login (password, approval code, other-identity proofs, 'Not your account?' -> login_error=new_account, which the wallet turns into POST /api/v1/accounts confirm_takeover). The wallet never uses the code lane. It is page-agnostic, so it needs little or nothing.

So the work is one server step plus three broker surfaces:

- [ ] Server: a mailed code as proof of a plain-mailbox address, giving an identity-proven session that /device/issue accepts for that exact address (mint.rs authorize_mint today wants a Full/password session; fallback-idp §3.2 says a mailbox-only bar MUST issue an exact-address config cert, no +* wildcard; amend 'a password session for SMTP-proofed addresses'). New address -> passwordless account. want_login only when the enrol rule is met.
- [ ] dialog.js: cold plain mailbox -> code first, password secondary; then the existing enrol / new-account screens
- [ ] /device-authorize page: same code-first step and a way in for an unknown address
- [ ] /registry-login page: reachable after a code proof; check first screen and the transfer hatch
- [ ] Device-local memory of 'signed in here with a password' to show password first
- [ ] Decide (Dan): the wildcard. Under §3.2 a mailbox-only proof gets an exact-address config cert, so a passwordless mailed-code account cannot make +tag (agent) identities until it reaches the stronger bar. Options: prompt to set a password when first needed; or define what else reaches the bar.
- [ ] Wallet: copy on the email prompt, test-mode selectors, e2e (wallet/e2e.mjs); optionally open /registry-login at the approval screen
- [ ] Keep the pick-a-password code lane as 'forgot password' only

Not yet traced: what authenticate_user does for an unknown address on /device-authorize; the wallet mediator and e2e details.

## Decisions 2026-12-07 (Dan), second round

- Password optional. Accounts made by a mailed code start without one.
- Nothing is usable before enrolment. After an address is proven on a new device (mailed code, bridge, or a primary's cert), our hosted pages and the native wallet block until the device is enrolled on the account holding it: enrol (password / approval / other address), reset, or transfer to a new account. No 'use the exact address in the meantime'. Rationale: simpler to understand; the account's contents stay closed; today a password already protects a mailbox address.
- Broker as issuer (mailbox, and as a separate tightening step Google/Bluesky): issues nothing until enrolled; exact address and +tag wildcard arrive together. The earlier 'wildcard' todo is void.
- Primaries: the domain's IdP issues its cert regardless; not illegal in the protocol for some other wallet to use it at once. Product behaviour, not a protocol MUST. No new wallet requirement in the spec.
- Stuck user (one address, no other device, forgot password): reset or transfer.
- A typed code, not a link.

Verified by reading:

- Transfer (membership.rs transfer_out -> identity_leaves): the old account's agents derived from the address are suspended, their certs and the warrants they or the address granted are suspended, held for a period so a return restores them.
- Native wallet does NOT block today: bootstrap.js persists the certs before attachAtRegistry, and registry.js ensure() says the wallet 'keeps working unattached until setup runs'. Needs changing.
- Web dialog already blocks (enrol step is part of the sign-in; cancel drops the certs).

Added work:

- [ ] Native wallet: do not keep or use the pair when enrolment is abandoned
- [ ] Reset from the add-this-browser step reuses the mailbox proof just made (no second mail); multi-address accounts still need their further proofs
- [x] Confirmed (Dan): an account whose ONLY address is the one just proven, with no password, is enrolled by that single proof, for a primary as for a mailbox
- [ ] Copy for the secondary choice on the code screen: something like a link 'I have a password' (Dan; needs workshopping). New users without a password must not feel lost; users with one must see what to do

## Built 2026-12-07: server step (v2 branch, not released)

Design note: enrolment today is built on certs (the registry counts a presentation made with the just-issued pair as the identity proof), so 'issue nothing until enrolled' cannot simply reorder the flow. Instead the broker issues for a plain mailbox on a code-proven session only when that one proof already meets the account's add-a-device rule; the existing flow then enrols the device with the login token from /device/issue. When the rule is not met nothing is issued, and the client offers the password, approval, reset or transfer.

- POST /wsapi/stage_mailbox_code {email}: mails a code, same answer whether or not an account exists; shares the per-IP window and per-address cooldown with the other code lane.
- POST /wsapi/complete_mailbox_code {email, token}: new address -> passwordless account; opens a Lightweight identity session for the address; answers {enrolled, account?, has_password?}. When enrolled it records a one-time, session-bound grant (the bridge-grant mechanism).
- /device/issue (cookie form): a plain mailbox on a Lightweight session issues only by redeeming that grant.
- POST /wsapi/mailbox_transfer {email, csrf}: 'Not your account?' under a mailbox proof made in this session within 30 minutes; moves the address to a new passwordless account (membership::transfer_out, old certs revoked), new session, grant.
- Security fix found on the way: /wsapi/set_password let ANY unadmitted session set a passwordless account's first password, which then passes the add-a-device bar. On an account with two or more addresses that turned one proven address (Google, Bluesky, a primary, and now a mailed code) into the whole account. Now an unadmitted session may set it only when what it proved already meets the bar.
- Tests: browserid-broker/tests/mailbox_proof_test.rs (9), fixture fix in session_level_test.rs; whole broker suite green.

Note for Dan: the transfer lets a mailbox holder take a plain-mailbox address off a password-backed account without the password. That is what he asked for today, and it reverses an older decision recorded in oidc.rs (epic shyj / 7ww7: 'a genuinely new mailbox holder's channel into a password-backed account stays the reset flow'). The old account is told, its agents under the address are suspended and held.

- [x] Server: mailed code as proof of a plain mailbox; issuance only when the rule is met; transfer
- [ ] Approval from another device on this lane (needs the account id from complete, then a way for the resulting login token to allow issuance)
- [ ] Reset reusing the proof

## Built 2026-12-07: web dialog (v2 branch, not released)

- Cold plain mailbox: the dialog mails a code and shows the code screen ('We sent a 6-digit code... New here? That's all you need.') with the link 'I have a password'. Password first only where this browser has signed in to the address with a password before (localStorage browserid:pw:<email>).
- Code accepted and enrolled -> the normal sign-in continues (certs, registry admission with the login token).
- Code accepted, not enrolled -> new screen 'Add this browser to your account': 'Enter my password' (when the account has one), 'Not your account?' -> the existing transfer screen -> /wsapi/mailbox_transfer, Cancel.
- The neutral password screen keeps 'Forgot your password?' (the choose-a-password lane) and 'No password, or new here? Email me a code' (the mailbox code).
- Stricter than first built: an account WITH a password is never enrolled by the mailbox alone, even with one address (Dan: 'has a password or more addresses' -> add this browser).
- The mailbox code has its own per-address cooldown scope so it does not block a following 'forgot my password'.
- e2e: page object and 7 specs follow the new first screen; new tests for a never-seen address (code only) and for a password account (add-this-browser, then password). Whole suite: 133 passed, 15 skipped. Broker suite green.

- [x] dialog.js: cold plain mailbox -> code first, password secondary
- [x] e2e for a never-seen address
- [x] Device-local memory of 'signed in here with a password'
- [x] Passwordless account with several addresses: approval now works on this lane

## 2026-12-07/08: approval on the mailbox path; first-password fix released

- The mailbox path now uses the SAME add-this-browser step as every other sign-in (dialog.js enrolStep): approval code from a signed-in device, the password behind 'Other ways', 'Not your account?'. The separate screen built first is gone. Why it was not automatic: that step ran only after certs existed (the account was looked up with them and the token it earns was spent with them); on this path no certs exist yet, by design.
- New POST /wsapi/mailbox_admit {email, login, csrf}: under the code-proven session, spends the login token the step earned (approval or password), records the one-time issuance grant, returns a fresh token of the same method for the registry login.
- Tests: mailbox_proof_test.rs (12); e2e 'a mailed code plus approval from a signed-in browser adds the new browser' (two browser contexts, approval on /account). Full e2e 134 passed / 15 skipped; broker suite green.
- The first-password fix was released on its own to main (c80e58d), with its own regression test in set_password_test.rs; Dan approved.
- Open (Dan deciding): keep the transfer on this path, or return to 'reset only' for password accounts (epic shyj).

Decision 2026-12-08 (Dan): keep the transfer on the mailbox path as built; no waiting period.

## 2026-12-08: fixes from Dan's first test on the rehearsal broker

- Account page had no way to set a first password: 'Change password' asked for a current one and submitting without it gave a 500. Now the button reads 'Set a password' on a passwordless account and uses /wsapi/set_password; update_password on a passwordless account is a clean refusal.
- The add-a-device rule counted a derived identity (a mingo handle with a parent on the account) as a second address ('2 of your 2 addresses'). account_auth::independent_identities: derived identities are neither counted nor accepted as proofs.
- Filed: browserid-ng-1vmj (the mint setting), browserid-ng-zzxo (settings design).
