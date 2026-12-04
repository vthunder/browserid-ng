---
# browserid-ng-y2kl
title: 'Registrar request proofs: rejection tests'
status: todo
type: task
created_at: 2026-12-04T17:03:56Z
updated_at: 2026-12-04T17:03:56Z
parent: browserid-ng-z4aa
---

`browserid-registrar/src/session.rs` (the /api/v1 DPoP-like proof check) has no unit tests; only replayed `jti` and an `invalid_proof` ordering check are tested.

- [ ] wrong `htm`
- [ ] wrong `htu` (other origin, path, query)
- [ ] `iat` outside the window
- [ ] `bh` missing or wrong on POST
- [ ] `alg` other than EdDSA; wrong `typ`
- [ ] proof signed by a key that isn't the session's login key

Each is a one-line bypass if it regresses.

Source: the 2026-12-03 cross-repo test review (static reading only; nothing was run, line numbers are as of that date). Confirm each gap in the code before writing tests.
