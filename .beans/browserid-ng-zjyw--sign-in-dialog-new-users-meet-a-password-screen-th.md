---
# browserid-ng-zjyw
title: 'Sign-in dialog: new users meet a password screen they cannot pass'
status: todo
type: bug
priority: high
created_at: 2026-12-07T15:01:55Z
updated_at: 2026-12-07T15:01:55Z
---

Dan, 2026-12-07 (found on the v2 rehearsal broker, not caused by v2): signing in with an address the broker has never seen shows 'Enter your password'. He expected to be asked to make an account, prove the email, or go to his IdP, and tried saved passwords instead. 'Email me a code' is a small link under the field. Unacceptable; fix right after v2 ships (Dan's call: after, not before).

Cause: the M7 enumeration hardening. address_info no longer says whether an account exists, so dialog.js falls through to showPasswordScreen({ optimistic: true }) for every cold address ('enumeration-safe optimistic screen').

Second cause in Dan's case: sandmill.org published only a v1 record, so the v2 broker did not treat it as an issuer and never sent him to his IdP. After cutover a primary domain with a v2 record goes to its IdP; check that path too.

- [ ] Design pass on the cold screen (e.g. code-first for unknown addresses, or password and code as equal choices) without restoring the enumeration oracle
- [ ] Copy that covers a new user
- [ ] e2e for a never-seen address
- [ ] Check the primary-IdP path for a v2 issuer domain
