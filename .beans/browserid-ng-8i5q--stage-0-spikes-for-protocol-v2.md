---
# browserid-ng-8i5q
title: Stage 0 spikes for protocol v2
status: completed
type: task
created_at: 2026-12-06T21:46:45Z
updated_at: 2026-12-06T21:46:45Z
parent: browserid-ng-wx0s
---

Throwaway code under prototypes/v2-spikes/. Plan: docs/plans/2026-12-06-key-agility-build-plan.md.

- [x] ML-DSA-44: sign in Rust, verify in Rust and Node (and the reverse); pick the Rust library
- [x] RSA-PSS 3072 signed with WebCrypto (Node's implementation), verified in Rust
- [x] Repeat the RSA-PSS check with a signature from a real browser: superseded. The frozen WebCrypto vector (test-vectors/rsa-pss-webcrypto-v2.json) is verified by core and the agent SDK, and the browser suite signs in Chromium against the broker on every run
- [x] DNSSEC answer signed with algorithm 18, validated with dnssec-prover (live Cloudflare zone and a self-made attester zone)
- [x] DNSSEC denial: done in the attester work (73rb: NSEC denials and their validation in the prover fork)
- [x] Real sizes of a presentation and an attester proof

## Summary of Changes

The spikes answered what the v2 build needed: ML-DSA-44 across Rust and Node, RSA-PSS from WebCrypto verified in Rust, an algorithm 18 DNSSEC answer, real sizes. The two items left open were overtaken by the build itself. Closed 2026-12-10.
