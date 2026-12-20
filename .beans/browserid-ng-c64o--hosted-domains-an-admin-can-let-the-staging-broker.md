---
# browserid-ng-c64o
title: 'Hosted domains: an admin can let the staging broker sign its addresses in'
status: in-progress
type: feature
priority: normal
created_at: 2026-12-20T10:40:05Z
updated_at: 2026-12-20T10:50:15Z
---

Dan, 2026-12-20. The hosted identity provider hands certs only to its trusted wallet origins (browserid.me), so an address at a hosted domain (sandmill.org) cannot sign in at the staging broker, and a staging stack cannot be tested with such an address.

A domain's admin can opt in, per domain, default off: the provider then also hands that domain's certs to the deployment's staging broker origins (STAGING_WALLET_ORIGINS; on browserid.me the default is https://id-staging.dsp.fyi, elsewhere none).

- [x] tenants.allow_staging (schema v50), store method, deployment's staging origins
- [x] /idp/device_cert and the support document (?domain=) honour it; the sign-in page asks with the domain
- [x] admin endpoint and the Domains page switch
- [x] tests (Rust, e2e where possible)
- [ ] push; staged
