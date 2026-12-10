---
# browserid-ng-ifh4
title: Removing an account's last address answers 500, not a plain refusal
status: completed
type: bug
priority: normal
created_at: 2026-12-09T21:46:18Z
updated_at: 2026-12-10T08:39:20Z
---

The broker logs 'Internal error: Cannot remove last email' and answers 500 when the last address of an account is removed. It is a refusal of a request, not a server fault: answer 4xx with a reason the client can show, and do not log it as an error. One browser test triggers it on every run (seen in /tmp/broker-e2e.log, 2026-12-09).

## Summary of Changes

The 500 came from the cookie endpoint POST /wsapi/remove_email, which no page called any more (the account page removes an address with the registry's detach, which refuses the last one with 409 last_identity; test in registry_api_test). The endpoint is deleted (2026-12-10) with its broker tests and the browser spec that exercised it, so nothing answers 500 for this.
