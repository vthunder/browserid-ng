---
# browserid-ng-e6s2
title: Agent approval fails when an external IdP assigns its own holder
status: todo
type: bug
priority: high
created_at: 2026-12-07T19:15:41Z
updated_at: 2026-12-07T19:15:41Z
---

Split from browserid-ng-9pbz (2026-12-07). Dan: we need to make sure to fix this.

Agent approval has the registry prepare the agent's holder, the page signs warrants against it, and `complete` refuses a primary-signed cert that carries any other holder (browserid-registrar/src/agent_provision.rs, 'supplied device cert does not carry the prepared holder').

The spec says the issuer assigns the holder (fallback-idp §3.2 / §7.4, audit 2026-11 D3). The hosted IdP gets around this only because it is the same server as the registry: it honours a supplied holder iff it equals the registry's record for the device key (prepared_holder_for_pubkey). An external primary has no such record, so a spec-following one assigns its own holder and approval fails. Any external IdP that works today does so by trusting the holder in the link, which is what D3 forbade for the hosted one.

Affected: every identity whose domain runs its own IdP (mingo.place handles, sandmill's own IdP if used, third parties).

## Direction to decide (keep the rule simple)

- The registry follows the issuer: take the holder from the returned cert and sign the warrants against that. Changes the order of steps on the approval page (cert first, then warrants) and needs a decision on how an issuer-assigned holder sits in the account's namespaces. This would also let the hosted exception go away, leaving one rule.
- Or a way for the registry to tell an external issuer which holder it prepared, that the issuer can verify (a signed statement from the broker). Adds protocol surface.

## Todo

- [ ] Reproduce with an external primary that assigns its own holder (test)
- [ ] Check what mingo's IdP and sandmill's IdP do with the holder in the link today
- [ ] Dan picks the direction
- [ ] Implement, including spec text
- [ ] Remove the hosted exception if the first direction is chosen
