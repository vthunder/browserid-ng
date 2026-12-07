---
# browserid-ng-1vmj
title: 'Account settings: remove or rework the ''before a device can mint keys'' setting'
status: todo
type: task
priority: normal
created_at: 2026-12-07T23:37:44Z
updated_at: 2026-12-07T23:37:44Z
---

Dan, 2026-12-08 (testing the sign-in UX on the rehearsal broker): the setting 'Before a device can mint keys for your plain mailboxes on its own, it must have proven [nothing / 1 / 2 addresses]' (account policy mint_proven, registry-api-v1 §5.2.7) is hard to understand; consider removing it.

- [ ] Decide: remove from the page only (keep the policy knob in the API), remove the knob, or reword
- [ ] If the knob goes: spec §5.2.7, policy.rs, account page
