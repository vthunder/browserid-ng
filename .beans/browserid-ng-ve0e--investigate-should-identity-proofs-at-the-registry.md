---
# browserid-ng-ve0e
title: 'Investigate: should identity proofs at the registry''s login require a marker scope?'
status: todo
type: task
priority: normal
created_at: 2026-12-10T08:47:45Z
updated_at: 2026-12-10T08:47:45Z
---

The broker accepts presentations addressed to its own origin as identity proofs in one function, proven_identities (routes/registry_login.rs). It checks audience, signature, revocation and that the address is an active non-agent identity of the account. It does not look at the warrant's scopes. Three things rest on it: registry_login_proofs (add a device by identity proofs), registry_login_hints (masked list of the account's other addresses) and recovery_proofs (password reset by identity proofs).

The deleted cookie endpoint auth_with_presentation required the warrant to carry the `registry` scope (bean ig9p), so that a warrant made for something else on the broker's origin (guestbook, demo sites) could not open a session on the account. That check went with the endpoint (2026-12-10) and has no equivalent here.

Dan 2026-12-10: makes sense overall, but not sure `registry` is the right scope. Investigate before changing anything.

- [ ] Is there a real path? Who can hold a presentation for a non-agent address, addressed to the broker's origin, made for another purpose (agents are excluded from the proofs; check external-primary agents with their own holder, pseudonymous handle identities, pages hosted on the broker origin)
- [ ] Is `registry` the right marker? The dialog adds it to every warrant for the broker's origin, demo-site sign-ins included (dialog.js, 'ig9p phase 1'), so today it only separates wallet-made warrants from others. Options: a narrower scope for identity proofs, a distinct audience for account access, or moving the other services off the broker origin (beans v96n, lq56)
- [ ] Which clients send what: dialog and desktop wallet (wallet/src/mediator.js) send login+registry; older native builds unknown (bean x41l)
- [ ] Come back to Dan with the smallest change before building
