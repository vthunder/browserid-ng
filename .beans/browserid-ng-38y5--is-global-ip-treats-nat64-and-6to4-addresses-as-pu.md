---
# browserid-ng-38y5
title: is_global_ip treats NAT64 and 6to4 addresses as public
status: todo
type: bug
priority: high
created_at: 2026-12-04T17:03:56Z
updated_at: 2026-12-04T17:03:56Z
parent: browserid-ng-z4aa
---

`browserid-verifier/src/verify.rs` `is_global_ip` reportedly treats `64:ff9b::/96` (NAT64) and `2002::/16` (6to4) as public, so an issuer host resolving there could reach an embedded private/loopback IPv4 through the SSRF guard. Untested.

- [ ] confirm in the code
- [ ] classify by the embedded IPv4 (or refuse these prefixes) and add tests

Source: the 2026-12-03 cross-repo test review (static reading only; nothing was run, line numbers are as of that date). Confirm each gap in the code before writing tests.
