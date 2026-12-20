---
# browserid-ng-c64o
title: 'Hosted domains: an admin can let the staging broker sign its addresses in'
status: completed
type: feature
priority: normal
created_at: 2026-12-20T10:40:05Z
updated_at: 2026-12-20T10:57:45Z
---

Dan, 2026-12-20. The hosted identity provider hands certs only to its trusted wallet origins (browserid.me), so an address at a hosted domain (sandmill.org) cannot sign in at the staging broker, and a staging stack cannot be tested with such an address.

A domain's admin can opt in, per domain, default off: the provider then also hands that domain's certs to the deployment's staging broker origins (STAGING_WALLET_ORIGINS; on browserid.me the default is https://id-staging.dsp.fyi, elsewhere none).

- [x] tenants.allow_staging (schema v50), store method, deployment's staging origins
- [x] /idp/device_cert and the support document (?domain=) honour it; the sign-in page asks with the domain
- [x] admin endpoint and the Domains page switch
- [x] tests (Rust, e2e where possible)
- [x] push; staged

## Summary of Changes

- Schema v50: tenants.allow_staging (default 0); store method set_tenant_allow_staging.
- Deployment's staging origins: STAGING_WALLET_ORIGINS; unset, browserid.me has https://id-staging.dsp.fyi, others none (return_origin::staging_from_env).
- /idp/device_cert answers a staging origin for a domain that opted in; the support document asked with ?domain= lists it; the hosted sign-in page asks with the domain.
- POST /wsapi/tenant/staging (admin, CSRF); /wsapi/tenant/list carries allow_staging and staging_origins; Domains, Settings has a 'Staging broker' card, hidden where the deployment has none.
- Tests: hosted_primary_test a_domain_admin_opts_in_to_the_staging_broker, no_staging_broker_no_option; sqlite round trip; authz tables. The Settings switch was driven once in a browser against a scratch broker (no committed e2e: a local test cannot activate a hosted domain, which needs DNS).
- Staged by run 50615531436 (4672c8f). The option matters on the production broker, which hosts the domains: it is there after a promote (Dan's call).
- Not run: a sandmill.org sign-in at id-staging end to end; that needs the promote and the switch turned on.
