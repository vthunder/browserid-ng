---
# browserid-ng-ext2
title: 'Domains: remove a domain that was never verified'
status: completed
type: bug
priority: normal
created_at: 2026-12-20T13:26:10Z
updated_at: 2026-12-20T13:34:07Z
---

Dan, 2026-12-20: a domain added by mistake (staging.browserid.org) sits at 'Waiting for DNS' with no way to remove it: Delete is in Settings, which only an active domain has. The endpoint already allows it; the list row lacks the button.

- [x] a Remove button on a waiting row, asked twice in place; test that the endpoint removes a waiting domain
- [x] push; staged

## Summary of Changes

- domains.js: a waiting domain's row has Remove; it asks 'Remove <domain>?' in place, then calls /wsapi/tenant/delete, which already allowed a domain's creator to delete it before verification.
- Test: hosted_primary_test a_domain_that_was_never_verified_can_be_removed (creator only; the name is free after). Driven once in a browser against a scratch broker.
- Staged (70b0dd1). In production after a promote (Dan's call).
