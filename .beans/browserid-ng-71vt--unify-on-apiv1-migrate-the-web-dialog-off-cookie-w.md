---
# browserid-ng-71vt
title: 'Unify on /api/v1: migrate the web dialog off cookie /wsapi, retire the duplicated surface'
status: completed
type: feature
priority: normal
created_at: 2026-08-28T21:00:26Z
updated_at: 2026-12-08T23:14:04Z
parent: browserid-ng-9yyk
blocked_by:
    - browserid-ng-d0xb
---

Target architecture (Dan, 2026-08-28, option iii from the convergence analysis): the web wallet (browserid.me dialog) uses the SAME standardized /api/v1 registry APIs as any other wallet, authenticated with a real DPoP token — not a parallel cookie /wsapi surface. Principle: /api/v1 = the browserid standard surface every wallet uses; /wsapi retains ONLY broker-implementation-specific endpoints that are not part of any /api/v1 spec (a wallet's private glue to services it's tightly coupled with — legitimately outside the browserid specs). The duplicated cookie versions of standardized operations are REMOVED once the dialog migrates.

## Feasibility (analysis 2026-08-28): feasible, no protocol change
The dialog already holds every ingredient to mint a DPoP token: non-extractable Ed25519 config keys + JWS signing (dialog.js:342-388,236-239), and it ALREADY builds a broker-audience presentation with the registry scope for the session-join (dialog.js:485-486,1068) — exactly what POST /api/v1/token wants (self-presentation grantor==grantee, registry scope, binds to the config key: api.rs:281-337). Work = token-acquire+cache, a browser buildProof() (twin of api.rs:427), and a token-mode apiCall threading Authorization: DPoP + DPoP headers. Subtlety: token is config-key-bound (api.rs:337) and mintable only AFTER login, so sequence is cookie-login(C) → mint token → registry calls(A/B); re-exchange on identity/holder switch.

## Endpoint classification (from the analysis)
(A) already share a *_core with /api/v1 — migrate the dialog's caller, then delete the /wsapi route:
- allocate_warrant_status → /api/v1/warrants/allocate_status (allocate_status_core)
- register_warrant → /api/v1/warrants/register (register_warrant_core)
- device_certs → /api/v1/devices (device_certs_core)
- holder_assignment → /api/v1/holders/assignment (holder_assignment_core)
- account-page: warrant_respond / warrant_requests / list_warrants / revoke_warrant / forget_warrant (all shared cores already)

(B) need a thin new /api/v1 route (reuse existing store/core), then migrate + delete /wsapi:
- browser_holder (default browsers-namespace prefix getter — no token route yet)
- record_device_cert → the new devices/register (d0xb §4) covers this
- parent_of (read-only identity-graph lookup)

(C) STAY cookie-only in /wsapi — credential/session/issuance-rooted, no token-lane analog by design (d0xb): authenticate_user, stage/complete_signin_code, set_password, stage_email/complete_email_addition, complete_handle_claim, session_context, address_info, list_emails, device/issue, auth_with_presentation. These are the broker's private auth+issuance surface; /device/issue specifically is how browserid.me's own fallback ceremony page reaches its backend — the web-native embodiment of the ceremony-page contract a native wallet hits, not a cross-wallet API.

## Retirement policy
For each (A)/(B) endpoint: migrate the dialog (and account page) to /api/v1, verify, THEN remove the /wsapi route + its handler (the shared core stays; only the cookie wrapper goes). (C) endpoints remain. Net end-state: /api/v1 is the whole standard wallet surface; /wsapi is a short list of broker-private auth/issuance/lifecycle endpoints.

## Sequencing
After native-wallet convergence (d0xb) proves token-lane ergonomics on the simpler client. Incremental + reversible: each (A) op moves independently with cookie fallback intact until its route is deleted. CI does not run e2e — run Playwright locally before deploying any dialog change (memory: ci-does-not-run-e2e).

## Risks
Every dialog change is the dialog.js class green-CI won't catch; migrate one operation at a time behind local e2e. Account page shares the (A) cores' envelopes — migrate it in lockstep or it breaks on the deleted routes.

## Correction (Dan, 2026-08-28): /device/issue is not a wallet API — it's the ceremony page's backend

Earlier framing wrongly listed /device/issue among 'broker-private endpoints the web wallet keeps calling'. It is not a wallet-facing API for ANY wallet. Issuance has no wallet API in the specs — only the device-authorization ceremony-page CONTRACT (pubkeys in fragment → certs via return_url). How the issuer mints behind that page (session check, authorize_mint, /device/issue) is issuer-internal and unspecified, same as a primary's internal minting.

The current web dialog calls /device/issue directly only because it FUSES two roles: wallet (keys, identity choice) + issuer ceremony page (human auth, mint trigger). That fusion is an implementation artifact.

**Target = separate the roles (option a):** the web dialog becomes a PURE wallet. For a fallback identity it drives the same-origin device-authorization ceremony page exactly as a native wallet does, gets certs via the return contract, registers via /api/v1. It then never calls /device/issue — issuance is fully internal to the ceremony page (possibly not even a distinct route, just the page's POST handler). One issuance implementation for all wallets; one place issuance security lives (9it0, mint bar, verification freshness).

**Revised surface model — three surfaces, not two:**
1. Standard WALLET APIs: /api/v1 (registry) + the device-authorization ceremony contract (issuance). Every wallet, identical.
2. Ceremony-PAGE-internal endpoints: the issuer page's own human-auth + mint (authenticate_user, stage/complete_signin_code, set_password, stage_email/complete_email_addition, complete_handle_claim, /device/issue, and the auth/session primitives it needs). NOT wallet-facing; issuer-implementation-private even when browserid.me runs it. A clean wallet calls NONE of these.
3. address_info / list_emails / session_context etc. are ceremony-page/discovery concerns, likewise not wallet APIs.

So a clean wallet has ZERO broker-private endpoints — it uses only surface 1. Whatever remains under /wsapi belongs to the issuer's ceremony-page role, not the wallet role. This makes 'the web wallet uses the same APIs as any wallet' literally true. Adds scope to this bean: dialog restructure to split wallet-role (chooser + keystore + /api/v1 + ceremony driver) from ceremony-page-role (login/mint UI behind device-authorization).

## Progress (2026-08-29, autonomous run)

**Landed + deployed:** shared browser token client common/js/registry-token.js (self-presentation mint → /api/v1/token exchange, DPoP proofs signed with the config key, per-config-cert token cache, 401 re-exchange). Dialog wallet-role calls migrated: warrants/allocate_status + warrants/register (login + SBO-grant ceremonies), record_device_cert self-heal → devices/register (verified pair + move guard), device_certs keystore hygiene → GET /api/v1/devices (now runs post-identity-selection; state.proofs stashed at startup). No /wsapi routes deleted yet (cookie fallback intact). Full e2e green.

**Reclassification during migration:** holder_assignment is NOT a wallet-role migration target for the dialog — it serves move-HEALING for a device whose certs were revoked at move time, which can never mint a token; it belongs to the ceremony role (like /device/issue). The /api/v1/holders/assignment route still exists for valid-cert wallets. parent_of deferred (read-only; needs a spec section before any /api/v1 route).

**Open question for Dan (blocks consent/account/authorize migration):** the cookie lane authenticates the SESSION account; the token lane authenticates the account owning the PAIR the token was minted from. On consent.html/account.html a multi-account browser could hold a pair from account X while the session is account Y — migrated pages would show X's inbox/warrants where today they show Y's. Options: (a) accept pair-account semantics (single-account browsers unaffected; deep-linked ?code= lane already cross-account by design); (b) classify the broker-hosted consent/account PAGES as hosted-convenience surfaces that legitimately stay on the cookie lane (the native wallet + dialog already use /api/v1 — 'duplicated surface' then means only the DIALOG's usage, which is now migrated); (c) migrate but pin the token pair to an identity the session owns (needs a cheap 'session owns X' check). Route deletions wait on this call.

**Also remaining:** the option-a role split (dialog as pure wallet driving /device-authorize instead of calling /device/issue directly) — sequenced last per the bean.

**Blocked (2026-08-29):** the account/consent-page migration + /wsapi retirements now wait on bean 1sb3 — Dan's account-concept analysis (the cookie authenticates to the ACCOUNT; pair-derived tokens authenticate resources and only resolve an account implicitly; the chooser UX depends on account-level reads the token lane doesn't offer).

## Moved out of registry-api-v1 (2026-09-07, Dan: internal notes do not belong in a public spec)

The cookie-lane relationship paragraph (was §4.6) and the legacy endpoint mapping (was §9) are preserved here for the migration work:

### 4.6 Relationship to the cookie lane

The `/wsapi/*` cookie+csrf surface remains a second consumer of the
same registry role; §9 maps it. A cookie session minted from a
presentation carries delegated authority and MUST NOT be weaker than
this lane per operation (§8 invariant 1, which binds only registries
that also serve `/wsapi`).


## 9. Legacy endpoint mapping (appendix)

| Legacy (cookie + csrf) | This API | Notes |
|---|---|---|
| `POST /wsapi/auth_with_presentation` | `POST /api/v1/session` | One presentation ⇒ cookie; a set of proofs on a named account ⇒ session at a tier (§4.3). Cookie lane stays. |
| `GET /wsapi/warrant_requests` | `GET /api/v1/requests` + `POST /api/v1/requests/claim` | Hidden GET mutation split out. |
| `POST /wsapi/warrant_respond` | `POST /api/v1/requests/respond` | Same bar. |
| `GET /wsapi/warrants` | `GET /api/v1/warrants` | |
| `POST /wsapi/register_warrant` | `POST /api/v1/warrants/register` | |
| `POST /wsapi/revoke_warrant` | `POST /api/v1/warrants/revoke` | |
| `POST /wsapi/forget_warrant` | `POST /api/v1/warrants/unlist` | Refuses live indexed rows without confirmation. |
| `POST /wsapi/allocate_warrant_status` | `POST /api/v1/warrants/allocate_status` | |
| `GET /wsapi/device_certs` | `GET /api/v1/devices` | |
| `POST /wsapi/revoke_device_cert` | `POST /api/v1/devices/revoke` | |
| `GET /wsapi/cert_revocation_status` | `GET /api/v1/devices/status` | |
| `GET /wsapi/holders` etc. | §5.5 table | |
| `POST /wsapi/record_device_cert` | `POST /api/v1/account/attach` | Legacy self-heal lane stays. |
| cookie-era transfer / link arms | `attach` (§5.6.1) + §4.5 | Same leaving effects, now with a hold. |
| — | `detach` / `delete` / `warrants/lookup` / `guard` | New. |
| `/warrant/request`, `/warrant/poll`, `/agent-provision/*` | — | Agent side; core §7.5. |
| `GET /wsapi/session_context` | — | CSRF has no equivalent here. |

2026-09-08: dialog moved from the DPoP token client to sessions (registry-session.js; registry-token.js deleted): Registry.ensure() = session or attach (+ guard, answered in the dialog for this broker: fresh password session passes by itself, otherwise the guard screen's Approve), allocate uses grantee, keystore hygiene reads /api/v1/certs. devices/register self-heal replaced by attach. 121 e2e green. Cookie /wsapi duplicates deleted in 0c49 step 13; the role split (dialog stops calling /device/issue) is NOT done.

## Re-scoped 2026-12-08 (Dan: complete this)

Direction (Dan): issuing depends on whether the device is enrolled (a live login key that meets the account's rule), not on whether a password was typed. The password is one way to prove who you are, not the only one. Found via eepj: every web page still asks for certs with the cookie, and that path reads only the session level, so a password-less account meets 'password required' at agent approvals, a second mailbox address, and cert renewal.

Audit Q6 does not conflict: it decided agent approvals go through the same issuing check as everything else, not that the check must be a password.

Remaining work, in order:
- [x] 1. One issuing decision for cookie sessions (account_auth::authorize_mint_for_session): the session's level, or the device's standing as an enrolled one (bound live login key + the account's mint rule). Used by /device/issue, FedCM and agent approval. 2026-12-08. The level is still read for a browser that is not yet enrolled; that goes in step 4. Note: an admitted cookie now issues without a key-signed request, which step 2 closes.
- [x] 2. Dialog asks for certs as a wallet (login key / the sign-in page contract); the cookie /device/issue only for a sign-in in progress (wmcl)
- [x] 3. Approval card and account page the same; chooser reads the registry roster (bjiv)
- [x] 4. Remove 'Choose a password' from the dialog, the level from the cookie session, fallback-idp §3.2 wording ('password session for a plain mailbox')
- [x] 5. Close out 1sb3 (answered by login keys + admission), ig9p (re-decide), 0vdu status

Map of the current logic: https://claude.ai/artifact/FjajPM21cASfPshQ7Nkja4

## Progress 2026-12-08 (steps 2-4)

- [x] 2. The dialog asks for certs on this browser's login key when it has one (Registry.callStored → key-signed POST /device/issue); the session is used only while a browser is being added or for a bridge proof made in it.
- [x] 3. The approval card and the consent page do the same.
- [x] 4a. /device/issue: the cookie carries only what the session proved; an enrolled browser must sign with its key. (FedCM and agent-provision/complete can only present the cookie, so they keep the session-bound-key standing from step 1.)
- [x] 4b. 'Choose a password' removed from the dialog. A password-less account on its own browser signs in or adds an address with no password; elsewhere it gets a mailed code.
- [x] 4c. fallback-idp-api-v1 §3.2 reworded: the mint bar is the device, not the password.
- [x] 5a. 1sb3 closed (answered by registry accounts + login keys).

Still open, each needs Dan:
- [x] (wmcl: the dialog is a wallet driving the sign-in page; the level is read only there) The session level field stays, as "password shown in this session": it is what lets a browser not yet enrolled be issued by password. Removing the field entirely means the dialog becomes a pure wallet driving /device-authorize (option a above); not done.
- [x] (2026-12-09: the approval card signs with the login key; FedCM keeps the cookie by decision) agent-provision/complete and FedCM still accept the cookie of an enrolled browser without a key-signed request (9mfw is the bean for moving the agent lanes).
- [x] (wmcl slice 5: a live login key is what signed in means, cookie or not) An enrolled browser whose 30-day cookie expired still has to re-prove an address before the dialog does anything (v2nb: certs are never a sign-in credential). A login key is one by the spec; opening the issuer session from the key would finish the model.
- [x] (bjiv done in wmcl, ig9p enforced then removed with its endpoint, 0vdu closed) bjiv: the cold chooser from the local cache (expired session) is still there; ig9p: keep or scrap; 0vdu: still 'draft' with two unchecked review boxes.

## 2026-12-09 (decisions with Dan)

- [x] Agent approvals: the card signs /agent-provision/complete with the login key; a key-signed call is judged by the account's mint rule; the cookie counts only for a password typed in that session. FedCM keeps the session-bound-key standing (Dan: keep it working).
- [x] ig9p enforced; 0vdu closed; bjiv folded into wmcl.
- The level field, the pure-wallet restructure and 'the login key keeps a browser signed in' are now wmcl, which Dan wants next.

## Summary of Changes

The web dialog is a standard wallet: registry calls on /api/v1 with its login key, certs from the issuer's sign-in page (wmcl), issuing decided by whether the device is enrolled and not by a typed password. The duplicated cookie endpoints are deleted, the last four on 2026-12-10 (auth_with_presentation, set_parent, record_device_cert, remove_email). What stays on the cookie: a sign-in in progress, FedCM, and the account, authorize and consent pages' own reads. Closed 2026-12-10.
