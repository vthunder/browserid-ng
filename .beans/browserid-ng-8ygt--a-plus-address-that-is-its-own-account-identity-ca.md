---
# browserid-ng-8ygt
title: A plus-address that is its own account identity cannot register a warrant
status: todo
type: bug
created_at: 2026-12-09T11:14:08Z
updated_at: 2026-12-09T11:14:08Z
---

Seen on staging 2026-12-09: a new account whose only address is name+tag@gmail.com signs in, but POST /api/v1/warrants/register answers 422 grantor_not_owned. register_warrant (browserid-registrar/src/api.rs) runs the grantor through delegator_of, which strips +tag on the assumption that a plus-address is an agent of the bare address; here the plus-address is the account's own identity and the bare address is not on the account. Sign-in still completes; the login warrant is just not recorded. It passes when the bare address is on the same account. Not from the wmcl work.

- [ ] Decide the rule: check the grantor as given first, fall back to the delegator only for agent identities
- [ ] Fix and test
