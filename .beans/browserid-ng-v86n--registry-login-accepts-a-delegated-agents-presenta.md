---
# browserid-ng-v86n
title: Registry login accepts a delegated agent's presentation as proof of its grantor
status: todo
type: bug
priority: high
created_at: 2026-12-12T00:36:12Z
updated_at: 2026-12-12T00:36:12Z
---

browserid-broker/src/routes/registry_login.rs proven_identities reads only r.email (the grantor). An agent holding an ordinary delegated warrant at the registry's own audience therefore counts as proof of the owner for add-a-device. Managed agents are now refused there (manager.is_some()), but the direct delegated case predates that. Decide: require grantee == email (self-grant) for login proofs, and check no wallet relies on the delegated form. Found during managed agents stage 2 (kw2g).
