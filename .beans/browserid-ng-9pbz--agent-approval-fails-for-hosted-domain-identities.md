---
# browserid-ng-9pbz
title: 'Agent approval fails for hosted-domain identities: two audit rules conflict over who assigns the holder'
status: completed
type: bug
priority: high
created_at: 2026-12-07T17:58:00Z
updated_at: 2026-12-07T19:15:45Z
---

Found at the v2 cutover (2026-12-07), not caused by it: Dan approved the pay service as danmills+escrow2@sandmill.org (hosted tenant) and got 'supplied device cert does not carry the prepared holder'.

Two rules disagree:
- The registry prepares the agent's holder, the page signs warrants against it, tells the identity's IdP the holder (&holder= on the device-authorize hop) and then requires the returned cert to carry it (browserid-registrar/src/agent_provision.rs, 'the PREPARED holder').
- Since the November audit (D3, commit 843e283) the hosted IdP ignores a caller's holder and assigns its own (fallback-idp §3.2 / §7.4).

So no agent can be approved under a hosted-domain identity since 2026-11-06. An external primary that follows the spec would fail the same way.

Options (Dan to choose; keep the rule simple):
- The registry follows the issuer: take the holder from the returned cert and sign the warrants against that (order of steps on the approval page changes; decide how a foreign-assigned holder sits in the account's namespaces).
- The hosted IdP accepts a supplied holder only when the co-located registry prepared it for this identity and key (fixes hosted tenants, not external primaries).

Also fixed the same day on the way here: the hosted sign-in page logged in with the +tag address (now the base address), and the idp_session cookie was an ML-DSA signature (now a MAC).

## Update 2026-12-07

The second option was already the rule: hosted_idp.rs honours a supplied holder iff it equals the one the registry prepared for the device key (prepared_holder_for_pubkey, bean 0246). Commit 843e283 also made the sign-in page drop the fragment's holder, so the hint never reached the server. Fix: the page passes it along (idp-device-authorize.js); guard test in audit_2026_11_ws4.rs. No rule change.

- [x] Page passes the holder hint
- [x] Dan approves pay and judge under sandmill.org addresses in production
- [x] External primaries that assign their own holder still fail: browserid-ng-e6s2

## Summary of Changes

The hosted sign-in page passes the fragment's holder to /idp/device_cert, so the existing rule (honour it iff it equals the registry's prepared holder for the key) applies again. Released as c5910f8. Verified in production 2026-12-07: Dan approved pay and judge as +tag identities at sandmill.org. The external-IdP case is browserid-ng-e6s2.
