---
# browserid-ng-ext2
title: 'Domains: remove a domain that was never verified'
status: in-progress
type: bug
priority: normal
created_at: 2026-12-20T13:26:10Z
updated_at: 2026-12-20T13:27:00Z
---

Dan, 2026-12-20: a domain added by mistake (staging.browserid.org) sits at 'Waiting for DNS' with no way to remove it: Delete is in Settings, which only an active domain has. The endpoint already allows it; the list row lacks the button.

- [x] a Remove button on a waiting row, asked twice in place; test that the endpoint removes a waiting domain
- [ ] push; staged
