---
# browserid-ng-97xh
title: 'Hosted domains: service accounts by registered key'
status: completed
type: feature
priority: normal
created_at: 2026-12-20T11:16:23Z
updated_at: 2026-12-20T12:04:01Z
---

Dan, 2026-12-20. A hosted domain's admin adds a service (paymaster@dulybound.org) by pasting the public key the service printed. The service then gets its certs with no browser and no person, and renews them itself while the entry is active. It acts as itself: no account at a broker, no grant.

- A service is a roster entry with a key in place of a password: it cannot sign in at the pages. An optional second key gets a config cert (a manager signs with one). The holder is fixed when the entry is made (default svc.<name>).
- POST /idp/service_cert {identity, assertion}: the assertion is signed by the registered key for the provider's origin. Answers the device cert, and the config cert when a second key is registered. Certs carry status refs on the domain's list, so disabling the entry and 'sign everyone out' work as for people; replacing a key revokes what the old one was issued.
- The mint (/idp/access_cert) is unchanged: it already asks only for a valid cert and an active entry.
- browserid-agent: get the certs by key; present as itself with no grant.

- [x] store: service columns on tenant_roster (schema v51), methods
- [x] POST /idp/service_cert; tests
- [x] admin: add/replace a service, list; the Users tab; tests
- [x] browserid-agent: service enrolment and its own grants; tests
- [x] push; staged

## Found while building

A presentation always carries a grant: an identity acting as itself presents a grant from itself to itself, signed by a config key. So a service has two keys, printed as one string (`first~second`) and pasted once. It signs its own v2 grants, which share the status of its config cert: revoking the cert revokes them.

## Summary of Changes

- Schema v51: tenant_roster.service_key, service_config_key, service_holder. A service is a roster entry with keys and no password: it cannot sign in at the pages or be given a password.
- POST /idp/service_cert {identity, assertion}: the assertion is by the registered key for <provider origin>/idp/service_cert. Answers the device cert, the config cert, and where to mint. Every refusal reads not_registered. Certs carry status refs on the domain's list; a revoked key's next cert moves to a fresh index, so a service comes back after 'sign everyone out'.
- POST /wsapi/tenant/roster/service (admin, CSRF): add a service or replace its keys; a replaced key's certs are revoked. The key is pasted as printed: first~second, and ~holder after them when the service names one. Users tab: 'Add a service', a 'service' mark and 'Replace key' on its row.
- browserid-agent: service::{ServiceKeys, fetch_certs, agent, is_not_registered}; DeviceAgent::add_self_grant (a v2 grant from the identity to itself, sharing its config cert's status).
- Tests: hosted_primary_test (three), sqlite round trip, authz tables, browserid-agent/tests/service_test.rs against a real provider. The Users tab was driven once in a browser against a scratch broker.
- Staged by runs 50619539295 and 50620142565 (ca1ba4f). In production after a promote (Dan's call).
- Not run: a service against production's provider.
