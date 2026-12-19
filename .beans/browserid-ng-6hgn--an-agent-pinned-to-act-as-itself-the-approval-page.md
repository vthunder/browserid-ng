---
# browserid-ng-6hgn
title: 'An agent pinned to act as itself: the approval page refuses grantor ''self'', and the Rust client cannot name the address'
status: completed
type: bug
created_at: 2026-12-19T10:57:04Z
updated_at: 2026-12-19T10:57:04Z
---

Dulybound's services need an address of their own under one account (handle+paymaster), acting as itself.

- [x] authorize.html: 'self' is not an address; do not answer it with the pin mismatch screen
- [x] browserid-agent: request_provision_as_itself(identity): pins grantee = the address, grantor = self
- [x] tests: SDK round trip, e2e of the page

## Summary of Changes

- authorize.html: a `self` grantor pin is no longer read as an address, so the request gets its normal screens and the permission screen offers "itself only".
- agent_provision.rs: `approver_owns_identity` gave the name rule only the part after the `+`, so an owner's own pinned `owner+name` counted as foreign. It now gives the whole local part; the base address must still be the approver's.
- browserid-agent: `request_provision_as_itself`.
- Tests: an SDK round trip and an e2e of the page.
