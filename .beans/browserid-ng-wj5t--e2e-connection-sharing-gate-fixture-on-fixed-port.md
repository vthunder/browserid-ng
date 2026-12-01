---
# browserid-ng-wj5t
title: 'e2e connection-sharing: gate fixture on fixed port 43510 flakes with EADDRINUSE'
status: todo
type: bug
tags:
    - browserid-ng
created_at: 2026-11-13T18:45:39Z
updated_at: 2026-11-13T18:45:39Z
---

Failed the merge-time rc / broker image + e2e for c66a1fb3 (PR #7, 2026-11-13; run 43482860089): gate-server.mjs listen EADDRINUSE :::43510, 130 other tests passed, same sha green on the mirror and locally. e2e-tests/tests/connection-sharing.spec.ts hard-codes GATE_PORT 43510 / ADMIN 43511 / CATCHER 43513.

## Todo
- [ ] Listen on port 0 and report the bound port (gate prints READY <port>), or pick free ports in the spec
- [ ] Same audit for other fixed ports in e2e-tests/
- [ ] Next approval batch (test code: normal route)
