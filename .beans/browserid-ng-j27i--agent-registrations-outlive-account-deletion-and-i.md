---
# browserid-ng-j27i
title: Agent registrations outlive account deletion and identity transfer
status: todo
type: bug
created_at: 2026-12-12T00:59:45Z
updated_at: 2026-12-12T00:59:45Z
---

browserid-registrar agents.rs: rows in agent_registrations are never deleted, so a later holder of the grantor address who grants the same manager inherits the earlier holder's registered (and cut-off) agents. Clear or fence them on account deletion and identity transfer. Also: 256-per-(grantor, manager) cap counts cut-off agents; revoked flag does not tell an owner's cut-off from a manager's retire; no 'manage limits' link on the row. From kw2g stages 3-4.
