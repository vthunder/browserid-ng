---
# browserid-ng-44l2
title: 'Attester: send key-change notice emails'
status: todo
type: task
priority: low
created_at: 2026-12-07T08:47:34Z
updated_at: 2026-12-07T08:47:34Z
---

The deployed attester (attester.browserid.me) has no SMTP settings, so the notices the change rules call for (email to the previous record's contact address on a key change, denial or pending change) are not sent. Dan, 2026-12-07: not important now, do later.

- [ ] Pick a sender and SMTP account for the attester (not the broker's: separate trust role)
- [ ] Set ATTESTER_SMTP_URL and ATTESTER_NOTICE_FROM in sandmill-infra secrets/attester.env.age
- [ ] Redeploy (dokku ps:stop attester first) and check a notice arrives for a test domain

Parent work: browserid-ng-73rb.
