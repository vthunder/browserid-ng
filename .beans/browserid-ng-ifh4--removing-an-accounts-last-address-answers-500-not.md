---
# browserid-ng-ifh4
title: Removing an account's last address answers 500, not a plain refusal
status: todo
type: bug
created_at: 2026-12-09T21:46:18Z
updated_at: 2026-12-09T21:46:18Z
---

The broker logs 'Internal error: Cannot remove last email' and answers 500 when the last address of an account is removed. It is a refusal of a request, not a server fault: answer 4xx with a reason the client can show, and do not log it as an error. One browser test triggers it on every run (seen in /tmp/broker-e2e.log, 2026-12-09).
