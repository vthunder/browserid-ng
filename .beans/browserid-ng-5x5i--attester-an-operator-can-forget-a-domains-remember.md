---
# browserid-ng-5x5i
title: 'Attester: an operator can forget a domain''s remembered keys'
status: completed
type: feature
priority: normal
created_at: 2026-12-20T14:04:24Z
updated_at: 2026-12-20T14:05:59Z
---

Dan, 2026-12-20: a 72-hour key-change hold on staging.dulybound.org blocked staging; the operator needs a standard way to clear it. Chosen: no new file; a command that removes what the attester remembers for the domain, written to the public log. Work is in ~/src/browserid-attester.

- [x] `browserid-attester forget <domain>`: log entry, state removed
- [x] The data directory is locked, so the command refuses while the attester runs
- [x] Tests, README
- [x] Push (CI builds the image; deploying it is Dan's)

## Summary of Changes

browserid-attester: `forget <domain>` command, `forgotten` log event, a lock on the log taken at open. 59 tests pass, clippy clean. Tried on a copy of the public log with the real state of staging.dulybound.org. Not deployed.
