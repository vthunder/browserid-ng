---
# browserid-ng-mbag
title: 'Staging: scripted run after each staging deploy'
status: todo
type: task
priority: low
created_at: 2026-12-08T14:43:36Z
updated_at: 2026-12-08T16:54:30Z
blocked_by:
    - browserid-ng-poco
---

Split from browserid-ng-poco (Dan, 2026-12-08): later, not part of setting staging up. A scripted run against staging covering the cases that broke on cutover day: hosted tenant sign-in through the proxy, +tag sign-in at a hosted domain, agent approval under a hosted identity, a pay/judge chain write, mingo join and post.

2026-12-08: the staging broker mails codes and prints them to its log (EMAIL_ALSO_LOG_CODES_ON=id-staging.dsp.fyi), so scripts/v2-rehearsal/mingo-post.mjs can read them with CODE_CMD while manual testers get real mail.
