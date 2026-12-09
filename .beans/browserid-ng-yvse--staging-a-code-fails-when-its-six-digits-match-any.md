---
# browserid-ng-yvse
title: Staging a code fails when its six digits match any other pending code
status: completed
type: bug
created_at: 2026-12-09T21:35:36Z
updated_at: 2026-12-09T21:35:36Z
---

pending_verifications had the six-digit code as its primary key, and unused rows were never purged (cleanup_expired_pending has no caller). A new code matching any row, live or abandoned, failed the request with a 500. Found as the browser suite's random failure (local DB held ~3,200 rows: about 1 stage in 300 collided).

## Summary of Changes
- Schema v48: table rebuilt without the key; rows older than a day dropped.
- delete_pending takes the pending record (address + kind + code); get_pending(secret) removed (no caller).
- create_pending purges rows older than a day.
- In-memory store had the same flaw silently (a matching code overwrote the other address's entry); fixed.
- Test: two_addresses_may_hold_the_same_code.
