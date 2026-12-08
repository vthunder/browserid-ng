---
# browserid-ng-x41l
title: 'Native wallet: cut a new build with the v2 key fixes'
status: todo
type: task
priority: deferred
created_at: 2026-12-08T14:27:28Z
updated_at: 2026-12-08T14:27:28Z
---

The fixes from browserid-ng-zjyw (typed public key stored with the pair, healKeys on load, mintAccess returns x, no pair kept when enrolment is abandoned) are on main but reach users only through a new wallet build. Deferred 2026-12-08: Dan will pick this up on their laptop. Run wallet/e2e.mjs first; it is not part of the release checks.
