---
# browserid-ng-m4ot
title: 'DoT discovery: cache authenticated answers and retry on timeout (D14 slow failures become hard rejects)'
status: todo
type: bug
priority: normal
tags:
    - browserid-ng
created_at: 2026-11-08T12:35:57Z
updated_at: 2026-11-08T12:35:57Z
---

Deferred until after the notice period (Dan, 2026-11-08).

browserid-dnssec/src/dns.rs `DnsFetcher::lookup`: every `_browserid.<domain>` query opens a fresh DoT connection to 8.8.8.8:853 with a 5 s timeout, and nothing caches the answer. A transport failure is a hard reject (audit D14, correct). The single retry only fires if the first attempt failed within TRANSPORT_RETRY_BUDGET (2 s), so the common slow failure (a hung connection timing out at 5 s) is never retried and becomes a user-visible sign-in/verification error that works on a second try. Seen about once in 36 CI runs before the offline test switch.

Callers: routes/primary.rs (auth_with_presentation, record_device_cert), registrar_glue.rs (verify_device_cert, check_status_ref), routes/device.rs, routes/status.rs, routes/hosted_idp.rs. The MX probe has its own cache and is not affected.

- [ ] Short cache of authenticated answers (Secure and secure NXDOMAIN; ~5 min or the record TTL), never of transport failures
- [ ] Retry covers timeouts too: e.g. 2 s per attempt, two attempts, instead of one 5 s attempt
- [ ] Transport failure stays a hard reject (D14 unchanged); tests for the timeout-retry path
