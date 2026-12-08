---
# browserid-ng-wmcl
title: 'Dialog becomes a pure wallet: sign-in and issuing live only in the sign-in page'
status: todo
type: feature
priority: high
created_at: 2026-12-08T22:59:30Z
updated_at: 2026-12-08T23:04:29Z
parent: browserid-ng-9yyk
---

Decided by Dan 2026-12-08: do this as soon as the remaining 71vt items are settled, not deferred further. This is option (a) recorded in 71vt on 2026-08-28: the web dialog keeps keys, identity choice and registry calls, and gets certs the way a native wallet does, by driving the same-origin /device-authorize sign-in page (embedded, since navigating the popup reads as a cancel to the calling site). The dialog stops calling /device/issue and the cookie /wsapi sign-in endpoints; the session level ('password shown in this session') then lives only inside the sign-in page.

Why: the dialog and the sign-in page each implement password, mailed code, add-this-browser, reset and the bridges. Two paths for the same thing is what hid the password-less bugs (eepj).

- [ ] Audit: what the dialog does that the sign-in page does not (add an address, primary hand-offs, parent substitution, reset by proofs, managed disclosure, anything else); size the work
- [ ] Plan back to Dan before building
- [ ] Build, moving the browser tests with it
- [ ] Delete the dialog's duplicate sign-in screens and the cookie endpoints only it used

Notes: I suggested having the scripted staging run (mbag) first as a safety net; Dan's call is asap, so treat mbag as helpful, not a blocker. Continues 71vt. Map of the current logic: https://claude.ai/artifact/FjajPM21cASfPshQ7Nkja4

## Decided with Dan 2026-12-08/09

- The login key is what keeps an enrolled browser signed in: live key = signed in for its mailbox addresses and agents, until the key expires (90 days after it last passed add-a-device) or is revoked. Bridged and primary addresses re-prove at their source when their certs lapse. No periodic re-proof on top. If a tighter policy is ever wanted, shorten the key's validity; never add a state where the key is valid but a re-proof is needed. (Replaces v2nb's session-first rule for the dialog: the key, not held certs, is the credential.)
- The session level field stays until this lands, then lives only inside the sign-in page.
- The cookie itself stays: a sign-in in progress needs it, and FedCM only sends the cookie (Dan: keep FedCM working for an enrolled browser's bound session).
- Agent approvals: the card signs with the login key; from an enrolled browser the server requires that; the cookie counts only for a password typed in that session (to build before this bean, under 71vt).

- [ ] bjiv: the chooser reads the registry's roster; delete the remembered-chooser cache (recallAccountEmails)
