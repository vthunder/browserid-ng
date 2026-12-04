---
# browserid-ng-pf57
title: 'POST /access/mint: negative-path tests, jti ordering and exp cap'
status: todo
type: task
created_at: 2026-12-04T17:03:56Z
updated_at: 2026-12-04T17:03:56Z
parent: browserid-ng-z4aa
---

`browserid-broker/src/routes/device.rs`: tests cover only the happy path, wrong signing key, revoked cert and provenance.

- [ ] cert issued by another domain
- [ ] config-purpose cert
- [ ] expired access request
- [ ] `c.domain` not this broker
- [ ] identity the cert doesn't authorize
- [ ] replay
- [ ] decide: `jti` is claimed before the domain/identity checks (a rejected request burns its jti)
- [ ] decide: nothing caps a long `exp`, so the in-memory replay set can grow

Source: the 2026-12-03 cross-repo test review (static reading only; nothing was run, line numbers are as of that date). Confirm each gap in the code before writing tests.
