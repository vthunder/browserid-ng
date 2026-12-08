---
# browserid-ng-eepj
title: A code-only account must choose a password before it can approve an agent
status: todo
type: bug
priority: normal
created_at: 2026-12-08T15:55:34Z
updated_at: 2026-12-08T15:55:34Z
---

Seen on staging 2026-12-08: a user who signed up with a mailed code alone (no password) joins a mingo community; the approval dialog (/authorize?code=apr_...) first shows 'Choose a password' (set-password-screen) and only then the approval. Decide whether approvals should need a password for such accounts, or whether the fresh mailbox proof / this enrolled device is enough. Found by scripts/v2-rehearsal/mingo-post.mjs, which now passes the step.
