---
# browserid-ng-qrcq
title: Consider a short cache for DNS discovery of a domain's issuer
status: todo
type: task
priority: low
created_at: 2026-12-09T21:46:18Z
updated_at: 2026-12-09T21:46:18Z
---

Production spends about 0.45 s on DNSSEC discovery for every /wsapi/address_info, even for a domain looked up a second earlier (measured 2026-12-09: ~0.45 s server time vs ~0.1 s for a trivial request). The same discovery runs on cert checks (accounts/lookup, account/attach), so a sign-in pays it several times. browserid-dnssec has no cache.

A short cache (per domain, a minute or so, shorter for failures) would speed up sign-in. Cost: a domain's _browserid change takes that long to be seen; decide whether that is acceptable for the revocation-on-authority-change sweep (bean 2913 / wmcl item 4), which relies on the domain's current answer.
