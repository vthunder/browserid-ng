---
# browserid-ng-2n93
title: 'Advisories on main after merge: hickory-proto 0.25.2 (8), libsqlite3-sys 0.30.1 (SQLite CVE)'
status: todo
type: bug
priority: high
tags:
    - browserid-ng
    - sbo
created_at: 2026-11-12T22:20:53Z
updated_at: 2026-12-01T01:12:22Z
---

supply-chain failed on browserid-ng main after the 2026-11-12 merge (run on 270c355c). These advisories reached the advisory db after the batch's rc / audit was green; rc / audit is presubmit-only, so they did not block the approved merge.

## hickory-proto 0.25.2 (via hickory-client 0.25)
- RUSTSEC-2026-0487/0489/0490/0491/0504/0505/0511/0512/0459: DNSSEC validation bugs (no fix in 0.25), text-format parser panics (zone file, SVCB/HTTPS), memory amplification from header record counts. Fixed in >= 0.26.2.
- Exposure: browserid-dnssec does NOT use hickory's DNSSEC validator; it trusts the resolver's AD bit over DoT to 8.8.8.8 (dns.rs). The validation bugs therefore don't reach us. Text parsing isn't used (we parse wire format). The header-count amplification applies to responses from the DoT resolver only.
- Fix: bump hickory-client to 0.26 (rustls version must match; see Cargo.toml comment). Fold together with browserid-ng-m4ot (DoT cache/retry) since both touch dns.rs.

## libsqlite3-sys 0.30.1
- SQLite CVE-2026-119375; fix is libsqlite3-sys >= 0.39, i.e. a rusqlite major bump. Check whether the CVE is reachable (broker store queries are fixed SQL), then upgrade.

## Todo
- [x] Check other repos: sbo main supply-chain (cargo deny + cargo audit) fails on the same hickory advisories plus RUSTSEC-2026-0514 (hickory-resolver 0.24, via sbo-core). sbo's DNSSEC is dnssec-prover, not hickory, so the validation bugs don't reach it either. mingo/pay/bsky main have no supply-chain run on push (checked 2026-11-12).
- [ ] hickory-client 0.26 upgrade
- [x] rusqlite/libsqlite3-sys upgrade (rusqlite 0.41.1, 2026-11-13)
- [ ] Next approval batch

## 2026-11-13: ignores instead of an upgrade, for now (Dan's call)
- hickory advisories ignored in browserid-ng .cargo/audit.toml and sbo .cargo/audit.toml + deny.toml with reasons, Review: 2026-12-15 (status table flags it once due). Merged via the exempt build-config lane.
- libsqlite3-sys fixed by rusqlite 0.41.1 + fallible_uint (exempt by Dan's override; disclosed in the next normal submission).
- When doing the hickory 0.26 upgrade (normal route): remove every RUSTSEC-2026-04xx/05xx hickory entry added on 2026-11-13, plus the older 0118/0119.

## 2026-12-01
More ignores added (exempt lane, review 2026-12-15): browserid-ng #10 adds curve25519-dalek RUSTSEC-2026-0620 (AVX-512 backend nightly-only in 4.1.3; fix needs 5.1 via ed25519-dalek, a major bump). sbo #6 adds hickory 0550/0551, zip 0545/0548 (sbo-zkvm), curve25519-dalek 0620, chrono 0543 (unmaintained). Upgrade list for after the freeze: hickory 0.26, curve25519-dalek 5.1 / ed25519-dalek, chrono replacement (optional). sbo #6 also pinned CI runners to ubuntu-24.04 (bundled rocksdb 8.10 fails under GCC on 26.04); a rocksdb upgrade would allow unpinning.
