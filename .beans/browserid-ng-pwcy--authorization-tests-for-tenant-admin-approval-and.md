---
# browserid-ng-pwcy
title: Authorization tests for tenant, admin, approval and status routes
status: todo
type: task
created_at: 2026-12-04T17:03:56Z
updated_at: 2026-12-04T17:03:56Z
parent: browserid-ng-z4aa
---

- [ ] `/wsapi/tenant/roster/state` and `/roster/password`: other tenant's admin, non-admin and bad CSRF are refused
- [ ] `/admin/create_account`, `/admin/pending_code`: `ADMIN_TOKEN` missing, empty, wrong
- [ ] registrar `/api/v1/approvals/:id`, `/approvals/:id/cancel`, `/api/v1/requests/:code`, `/agent-provision/resolve`: owner-only poll/cancel, single-use codes
- [ ] `/status/:domain`
- [ ] thin-coverage handlers worth unit tests: `hosted_idp.rs`, `email.rs`, `fedcm.rs`, `primary.rs`, `session.rs`

Source: the 2026-12-03 cross-repo test review (static reading only; nothing was run, line numbers are as of that date). Confirm each gap in the code before writing tests.
