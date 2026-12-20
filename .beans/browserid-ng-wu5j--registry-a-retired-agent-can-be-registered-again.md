---
# browserid-ng-wu5j
title: 'Registry: a retired agent can be registered again'
status: completed
type: feature
priority: normal
created_at: 2026-12-20T17:30:10Z
updated_at: 2026-12-20T17:46:39Z
---

Dan, 2026-12-20: removing an agent at its manager and adding it again under the same address was refused for good (409 agent_revoked). The bit must stay final; the name need not.

- [x] register: a registration whose bit is set is replaced by a new one on a fresh index; the old index stays set (up to 64 times)
- [x] Store: renew a registration's index and object
- [x] Spec: registry-api-v1 5.7, protocol invariant 17
- [x] Tests (90 suites ok, clippy clean)
- [x] Staged, and promoted at Dan's ask (broker ca1ba4f -> ba6d468)

## Summary of Changes

register replaces a revoked registration with a new one on a fresh index (subject `<triple>#n`, up to 64); the old bit stays set. Store method renew_agent_registration in the registrar trait, the broker's stores and the glue. Specs and three tests updated.
