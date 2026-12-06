---
# browserid-ng-8i5q
title: Stage 0 spikes for protocol v2
status: in-progress
type: task
created_at: 2026-12-06T21:46:45Z
updated_at: 2026-12-06T21:46:45Z
parent: browserid-ng-wx0s
---

Throwaway code under prototypes/v2-spikes/. Plan: docs/plans/2026-12-06-key-agility-build-plan.md.

- [x] ML-DSA-44: sign in Rust, verify in Rust and Node (and the reverse); pick the Rust library
- [x] RSA-PSS 3072 signed with WebCrypto (Node's implementation), verified in Rust
- [ ] Repeat the RSA-PSS check with a signature from a real browser
- [x] DNSSEC answer signed with algorithm 18, validated with dnssec-prover (live Cloudflare zone and a self-made attester zone)
- [ ] DNSSEC denial: needs new prover code, not attempted
- [x] Real sizes of a presentation and an attester proof
