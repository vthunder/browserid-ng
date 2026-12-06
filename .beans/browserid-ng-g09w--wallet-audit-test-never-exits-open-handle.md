---
# browserid-ng-g09w
title: wallet audit test never exits (open handle)
status: todo
type: bug
created_at: 2026-12-06T23:22:50Z
updated_at: 2026-12-06T23:22:50Z
---

wallet/test/audit_2026_11_ws4.test.mjs: all 10 tests pass, then the process hangs until killed, so node --test reports the file as cancelled. Same on main (checked 2026-12-07). Something it starts (bridge server?) is not closed in after().
