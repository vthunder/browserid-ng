---
# browserid-ng-t4t2
title: Grants a person gives an agent or manager are signed as browserid-warrant-v2
status: completed
type: bug
created_at: 2026-12-14T00:32:08Z
updated_at: 2026-12-14T00:32:08Z
---

Found 2026-12-14 in the first Dulybound deal: the broker's approval page (authorize.html signDeviceWarrant) signed delegated grants in the retired browserid-warrant-v1 format. @browserid-ng/agent 2.1.0 refuses a managed bundle whose manager grant is v1, so both of Dulybound's agents (Scout, Glossa) held record and relay grants they could not use. Server-side verifiers still accept v1, so no test noticed.

## Summary of Changes
- signDeviceWarrant signs v2: binding [{kind: holder, matcher}], status required (no status ref means nothing is signed).
- CSP hash for authorize.html updated.
- e2e paired-provisioning (bundled grants) checks the picked-up grant is v2 with a holder binding and a status ref; it fails on the old page (got v1).
- People who allowed Dulybound before this must allow it again; Dulybound now asks by itself (dulybound-app).
