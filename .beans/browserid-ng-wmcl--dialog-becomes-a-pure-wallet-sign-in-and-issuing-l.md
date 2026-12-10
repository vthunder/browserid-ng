---
# browserid-ng-wmcl
title: 'Dialog becomes a pure wallet: sign-in and issuing live only in the sign-in page'
status: completed
type: feature
priority: high
created_at: 2026-12-08T22:59:30Z
updated_at: 2026-12-09T16:06:50Z
parent: browserid-ng-9yyk
---

Decided by Dan 2026-12-08: do this as soon as the remaining 71vt items are settled, not deferred further. This is option (a) recorded in 71vt on 2026-08-28: the web dialog keeps keys, identity choice and registry calls, and gets certs the way a native wallet does, by driving the same-origin /device-authorize sign-in page (embedded, since navigating the popup reads as a cancel to the calling site). The dialog stops calling /device/issue and the cookie /wsapi sign-in endpoints; the session level ('password shown in this session') then lives only inside the sign-in page.

Why: the dialog and the sign-in page each implement password, mailed code, add-this-browser, reset and the bridges. Two paths for the same thing is what hid the password-less bugs (eepj).

- [x] Audit: what the dialog does that the sign-in page does not (see Audit section below)
- [x] Plan back to Dan before building (the slices below, agreed 2026-12-09)
- [x] Build, moving the browser tests with it
- [x] Delete the dialog's duplicate sign-in screens and the cookie endpoints only it used

Notes: I suggested having the scripted staging run (mbag) first as a safety net; Dan's call is asap, so treat mbag as helpful, not a blocker. Continues 71vt. Map of the current logic: https://claude.ai/artifact/FjajPM21cASfPshQ7Nkja4

## Decided with Dan 2026-12-08/09

- The login key is what keeps an enrolled browser signed in: live key = signed in for its mailbox addresses and agents, until the key expires (90 days after it last passed add-a-device) or is revoked. Bridged and primary addresses re-prove at their source when their certs lapse. No periodic re-proof on top. If a tighter policy is ever wanted, shorten the key's validity; never add a state where the key is valid but a re-proof is needed. (Replaces v2nb's session-first rule for the dialog: the key, not held certs, is the credential.)
- The session level field stays until this lands, then lives only inside the sign-in page.
- The cookie itself stays: a sign-in in progress needs it, and FedCM only sends the cookie (Dan: keep FedCM working for an enrolled browser's bound session).
- Agent approvals: the card signs with the login key; from an enrolled browser the server requires that; the cookie counts only for a password typed in that session (to build before this bean, under 71vt).

- [x] bjiv: the chooser reads the registry's roster; delete the remembered-chooser cache (recallAccountEmails)

## Audit 2026-12-09 (read-only sweep by a subagent; line refs not re-checked by me)

Blocker: /device-authorize is in the strict CSP tier (X-Frame-Options DENY, frame-ancestors 'none'; routes/mod.rs csp_tier). Only /authorize may be framed, by the same origin. The page also returns only via window.opener or by navigating to return_url; neither works inside the dialog's iframe.

Already in the sign-in page: password, mailed code, add-this-browser after a mailed code (approval or password), reset after a mailed-code proof, 'Not your account?', password before linking a bridge, re-verify a stale address, Google and Bluesky (popup only).

Missing from the sign-in page:
- cold 'forgot password' (stage/complete_signin_code)
- reset by identity proofs (page says 'finish at origin')
- same-tab fallback when a bridge popup is blocked (dialog has one)
- add an address to the account
- primary<->secondary transition states (page ignores address_info.state)
- it passes no holder (issuer assigns a fresh one); the dialog keeps one holder per browser
- it always asks for a click on a live session; issues by cookie only

Stays in the dialog as wallet work: keys, presentations, /access/mint, primary IdP popups (already driven the native way), consent/admission cards, managed disclosure, takeover prompt, parent substitution logic.

Account reads the dialog takes from the cookie today, to move to key-signed calls:
- list_emails (chooser: roster, agents, derived, proof class): /api/v1 roster has only identity + state
- browser_holder: /api/v1/holders gives prefixes
- parent_of / set_parent: no /api/v1 route; needs a spec section
- auth_with_presentation (join a primary to the account, finish holder moves): no /api/v1 route; account/attach probably covers it (unverified)
- registry_login_hints / registry_login_proofs: the registry login page's backend

Tests: 19 of 27 e2e specs (about 110 tests, upper bound) drive the dialog's own sign-in screens; 2 specs (21 tests) already drive /device-authorize.

Native caller of the page today: the Electron wallet (wallet/src/bootstrap.js), return_url lane only, picks up the login token. Correction to my earlier note: I have not confirmed which client, if any, issues on the login key apart from the web pages since 71vt.

Fits the spec as: the sign-in page for a first proof or adding the device; key-signed re-issue (fallback-idp §3.3) for mailbox and agent addresses once enrolled, which the dialog already does since 71vt.

## Decisions 2026-12-09 (Dan)

- Sign-in page UX is fine as the surviving set of screens. /account signs in through the dialog (its own form is deleted), added to slice 2.
- Registry API additions approved: attach gains optional derived_from; roster entries gain optional derived_from and agent. No API for proof class (cert prov vs address_info), primary join (attach), browsers prefix (holders). Agent public names drop from the chooser.
- Open: registry-login page overlaps the sign-in page's add-this-device step; settle during slice 2.

## Slices

- [x] 1. Sign-in page embeddable by the dialog (same origin), returns certs to it, reuses the browser's holder (optional holder fragment param, fallback-idp §3.1/§3.2)
- [x] 2. Dialog embeds the page for password, mailed code, add-this-browser, reset (signInAtIssuer); page gained choose-a-password by mailed code and hands reset-by-proofs to the embedding wallet; /account signs in through the dialog; dialog's verify/create screens and their code deleted (2026-12-09)
- [x] 2b. scripts/v2-rehearsal (sign-in.mjs, mingo-post.mjs, chain-post.mjs) drive the embedded page (syntax-checked, not run). scripts/e2e/*.mjs were already stale before this (they expect a new address to open the create screen) and are left alone.
- [x] 2c. Settled by 2913: the sign-in page's add-this-device step is gone; the dialog's screen is the only one in the browser, and the registry-login page stays for native wallets
- [x] 3. Google and Bluesky through the page: embedded, the page starts the provider window at once (the dialog opens it for the page, which has no click of its own, and relays its messages); blocked, the page shows its Continue button and opens the window itself; in redirect mode the page asks the dialog to navigate (browserid:bridge_redirect) and the resume entry points embed the page again (resumed=1 / handle_attestation / bridge_error). Dialog's password and one-more-tap screens deleted. Adding a Google or Bluesky address to a signed-in account goes the same way (bridge=1). e2e: tests/dialog-bridge.spec.ts (7), all faked providers; not exercised against real Google or Bluesky
- [x] 4. Add an address through the page (add=1): a mailbox gets the mailed code there and is added to the signed-in account, then the page says browserid:added and the dialog gets the certs on its login key (the page's cookie issue would ask a password-less account for a password); Google and Bluesky addresses go to the provider and the page issues on the grant. Dialog's add-code screen deleted. Primary addresses still go to their own issuer from the dialog
- [x] 5. Account reads on key-signed calls (roster with derived_from/agent, holders prefix, attach for primaries); spec + registrar
- [x] 6. Delete the cookie endpoints only the dialog used (2026-12-10: auth_with_presentation, set_parent, record_device_cert; mailbox_admit and mailbox_transfer went with 2913). The dialog uses the cookie only for a sign-in in progress, which Dan decided stays

## Notes from slice 2

- Embedded, the page skips its 'Authorize this device?' click on a live session (choosing the address in the wallet was the gesture) and falls to the cold steps when that session cannot have the address.
- The dialog's password screen survives only as the confirm before linking Google/Bluesky (slice 3 removes it).
- The cookie still exists after the page signs in (same origin), so everything after sign-in works as before; slices 5 and 6 remove that dependence.
- A browser that signs in at /account now holds certs for the address (it used to hold a login key only).

- Registry side of slice 5 done early (2026-12-09): attach takes derived_from, session-body roster carries derived_from and lists agent identities with agent: true (spec §4.5, §5.2.4; test attach_records_what_an_identity_rides_on_and_the_roster_says_so). The dialog still reads these from the cookie endpoints until slice 5.

## Slice 3 notes (2026-12-09)

- Fixed on the way: the dialog's issuer fallback was location.hostname (no port), so a redirect-mode resume on localhost:3000 was refused with 'wrong target domain'. Now location.host. Production is unaffected (no port).
- Page fragment params the dialog alone uses (ignored unless embedded): hop=redirect, bridge=1, resumed=1, handle_attestation, bridge_error. Not in the issuer spec: they are private between this origin's page and dialog, like browserid:recovery.
- Not covered by a test: the smtp-to-Google upgrade nudge (bridge=1 under a live session), and a real provider round trip.

## Slice 5, first part (2026-12-09)

Done: the dialog opens on the registry roster read with the stored login key (Registry.openStored); a live key is what 'signed in' means (chooser, completeSignIn, the mailbox route in handleEmailChosen, sessionOwnsEmail); the issuer cookie counts only for the address a sign-in in progress just proved. Remembered-address cache and the cold chooser deleted; agent public names dropped from the chooser; what an address rides on is read from the roster (cookie parent_of only as the mid-sign-in fallback).

Behaviour change to know about: ending only the cookie session (POST /wsapi/logout, a cleared cookie) no longer signs a browser out of the dialog. Sign-out at /account revokes and forgets the key, which does. e2e helper signOutOfBrowser does the same; new test 'a browser whose login key is live opens on the account address list, cookie or not'.

Still on the cookie (rest of slice 5, then 6):
- set_parent (should be attach with derived_from; check that a second attach of a recorded pair records it)
- auth_with_presentation (join a primary to the account, holder moves) -> attach
- browser_holder -> holders prefix / the holder in held certs
- list_emails for proof classes only (keystore hygiene and the smtp-to-Google nudge); decided replacement: cert provenance vs address_info
- session_context: brokerDomain at start-up, the in-progress check in completeSignIn/sessionOwnsEmail
- /device/issue cookie fallback in issueDevicePair, registry_login*, recovery_proofs, logout in the admission-failure path

## Slice 5, parent link (2026-12-09)

The dialog records what a derived identity rides on with the key-signed attach (derived_from) in place of the cookie call /wsapi/set_parent. Server side was already there and tested (attach_records_what_an_identity_rides_on_and_the_roster_says_so). No local browser test is possible: it needs a second issuer, and local tests run with DNS discovery off. Checked on staging with scripts/v2-rehearsal/mingo-post.mjs MODE=handle.

## Slice 5, join and holder (2026-12-09)

- The dialog joins an identity from another issuer through the registry session (ensureRegistryAdmission) in place of the cookie call /wsapi/auth_with_presentation. Dan chose: an identity another account holds moves only after the person says yes (the registry's existing takeover question), no longer silently.
- The account's browsers prefix comes from GET /api/v1/holders on the login key, in place of /wsapi/browser_holder. No server change: attach already adopts the prefix and labels the device.
- Keystore tidy-up no longer reads proof classes: the broker revokes stale-class certs when an address is re-proved, so the revoked row covers it.
- Still on the cookie: the smtp-to-Google nudge reads list_emails (decision pending), session_context, the /device/issue fallback, registry_login*, recovery_proofs, logout on admission failure.

## Domain answer change (2026-12-09)

- [x] Broker revokes what it issued for a domain when the domain's answer changes (own issuer, gmail with Google on, Bluesky handle); triggered by the lookup, issuance and access mint; issuing refuses anything but the current answer. Spec: fallback-idp-api-v1 §3.2. Workspace-guessed domains keep both proofs.
- [x] Dialog nudge and its list_emails read removed.
- [x] Mailed codes refused for gmail addresses (Google on)
- [x] Password reset from a fresh Google sign-in (a Google sign-in on a mail-proven address acts as a mailed code: signs in when the one proof meets the account rule, else an identity session); notice mail to every address on any reset. Not exercised in a browser: local and staging have no Google client.
- [x] Workspace address proved by Google can be re-proved by mailed code; the page offers 'Email me a code instead' beside Google sign-in (lookup field mailed_code), and mails only on that click
- [x] Google client on staging (sandmill-infra bin/set-google-oidc.sh)
- Browser run of the gmail and Workspace paths on staging (Dan): moved to browserid-ng-n610

Promoted to production 2026-12-09 at c0781da (broker only). First gmail sweep on production revoked 6 cert rows.

## Summary of Changes

The web dialog is a wallet: it keeps keys, the choice of address and registry calls, and gets certs from the issuer's sign-in page, which it embeds. Password, mailed code, reset, Google and Bluesky, and adding an address all happen in that page. A live login key is what signed in means; the account is read on key-signed calls (roster, holders, attach with derived_from). The fallback issues on proof of the address, and adding the browser to the account is one step, in the dialog (2913).

What the dialog still takes from the issuer's cookie session, all for a sign-in in progress (before the browser has a usable login key): session_context (the CSRF token and whether the session just proved the chosen address), the /device/issue fallback when the key cannot have the address yet, parent_of before there is a roster, and logout when adding the browser fails. registry_login, registry_login_hints, registry_login_proofs and recovery_proofs are the registry login's own backend, shared with the registry-login page.

Left as it is: /wsapi/remove_email has no page calling it (the account page uses the registry's detach) but is not the dialog's; it has its own broker and browser tests. /wsapi/browser_holder is still read by the authorize and consent pages.

Deleting auth_with_presentation also removed the only test of the registry-scope refusal (bean ig9p), which applied to that endpoint alone.
