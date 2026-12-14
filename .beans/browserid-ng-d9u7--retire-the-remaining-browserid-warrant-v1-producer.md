---
# browserid-ng-d9u7
title: Retire the remaining browserid-warrant-v1 producers
status: todo
type: task
created_at: 2026-12-14T00:32:08Z
updated_at: 2026-12-14T00:32:08Z
---

v1 is retired (spec §5) but still made in several places; verifiers (browserid-core Warrant::parse) still accept it, so nothing fails until a strict reader (the JS agent library) meets one.

- [ ] broker static/dialog.js:920 (sign-in self-grant)
- [ ] broker src/routes/fedcm.rs (Warrant::create)
- [ ] wallet src/login.js, src/mediator.js
- [ ] browserid-core Warrant::create makes v1 (callers should move to create_v2, which needs a status ref)
- [ ] dulybound-app manager.rs sign_in_grant (Warrant::create; needs a status ref to go v2)
- [ ] browserid-pay sdk/agreements chain.mjs isWarrantTyp still reads v1
- [ ] then: refuse v1 in Warrant::parse (audit S3)
