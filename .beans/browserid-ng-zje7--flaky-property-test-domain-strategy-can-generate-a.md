---
# browserid-ng-zje7
title: 'Flaky property test: domain strategy can generate an invalid punycode label (xn--.com)'
status: todo
type: bug
created_at: 2026-12-06T22:34:02Z
updated_at: 2026-12-06T22:34:02Z
---

browserid-core/tests/audit_2026_11_ws3_proptest.rs: domain() can produce a label starting xn--, which is invalid punycode, so the identity equals nothing (itself included) and config_cert_subaddressing / auth_cert_identity_is_exact fail. Rare (seen once, 2026-12-06, input d = "xn--.com"). Fixed on branch v2 by filtering such labels out of the strategy. main still has the flake and its tests gate releases: cherry-pick the strategy fix.

- [x] Fix on v2
- [ ] Cherry-pick to main
