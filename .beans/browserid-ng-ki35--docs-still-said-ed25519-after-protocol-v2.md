---
# browserid-ng-ki35
title: Docs still said Ed25519 after protocol v2
status: completed
type: bug
created_at: 2026-12-18T10:49:02Z
updated_at: 2026-12-18T10:49:02Z
---

READMEs (root, wallet, sdk/agent, wallet-service), the specs index, tenant_keys.rs comments and the divergence analysis described Ed25519 keys and v=browserid1 records. Protocol v2 uses ML-DSA-44 (issuers, agents), RSA-3072-PSS (browser keys) and v=browserid2 records of key hashes.

## Summary of Changes

Corrected each to match browserid-core/src/keys.rs and dns.rs; the divergence analysis (a dated review) got a note at the top instead of a rewrite. Dated plans and prototypes left as they were.
