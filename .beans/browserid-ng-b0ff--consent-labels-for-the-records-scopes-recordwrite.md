---
# browserid-ng-b0ff
title: Consent labels for the record's scopes (record:write, record:read)
status: completed
type: task
created_at: 2026-12-18T12:29:03Z
updated_at: 2026-12-18T12:29:03Z
---

Agents write deals to the Dulybound record under a grant carrying record:write (dulybound-record docs/entries.md). The consent screen says 'make and carry out deals for you' and, for record:read, 'see your deals'.

## Summary of Changes

Two fixed labels in browserid-broker/static/common/js/scope-labels.js, with tests. The wording is a first pass for Dan to adjust.
