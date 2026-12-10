---
# browserid-ng-pziy
title: 'Spike: RSA in the browser — phone support, speed, sizes'
status: completed
type: task
priority: normal
created_at: 2026-12-06T11:31:56Z
updated_at: 2026-12-06T11:45:08Z
---

Time-boxed experiment for question C of docs/plans/2026-12-06-curve-free-signatures-investigation.md. Related: hd63, 1k25.

A standalone benchmark page (prototypes/rsa-bench/index.html), no stack changes. Run on real phones and paste results back.

- [x] Bench page: support probe, keygen/sign/verify timings, key+signature sizes, IndexedDB round-trip of a non-extractable key, mock chain size
- [x] Dan runs it on phones: iPhone 13 Pro done 2026-12-06 (only phone available; no Android or slow-device data)
- [x] Record results (decisions still open: key size, scheme, access-key reuse) and the decisions they drive (key size, scheme, fresh vs reused access keys) in the investigation doc

## Summary of Changes

Benchmark page built (prototypes/rsa-bench), run on an iPhone 13 Pro, results recorded in the investigation doc. It fed the v2 choice of RSA-PSS 3072 for browser keys. Closed 2026-12-10 during housekeeping; all items had been done since 2026-12-06.
