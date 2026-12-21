---
# browserid-ng-q4rw
title: 'Approval cards in plain words: who, what, how long, how to stop'
status: completed
type: feature
created_at: 2026-12-21T19:10:59Z
updated_at: 2026-12-21T19:10:59Z
---

Dan, 2026-12-21 (from the Dulybound onboarding work, dulybound-app-ea29; drawn on the Dulybound design canvas, board 'The BrowserID page'). The cards asked a person to follow credentials, certification and signing. Now each says who gets the power, what they may do, where and for how long, and how to stop it, with the rest under Details.

## Summary of Changes

- scope-labels.js: abilities(grants) lists each ability once across sites, in the table's words; site/sites name an https audience by its host and anything else whole; the manage:agents label is 'connect agents for you and set their limits'.
- authorize.html and consent.html: the outside-service card is titled 'Let <address> act for you?' (the address that gets the power, which only its holder can use; the name it gives itself is a second line, no UNVERIFIED badge); the agent's permission card is 'Let <name> use <sites>?'; both list abilities, then 'At <sites>. For 90 days. You can stop it any time at <host>.', Allow / Don't allow, and Details (acts as, allowed to, where, ends). The For/By table and its hint are gone. A choice of identity stays on the card.
- The check and name cards for a new agent are shorter. Buttons say Allow / Don't allow throughout consent.html.
- dialog.html is titled BrowserID, not Sign In.
- A non-https audience still carries its warning chip.

## Not done

- The connection, authoring and acts-as-you cards in consent.html keep their shape (they share the new ability list and button words).
- The sign-in screens.
- Seen only in a harness that renders the card functions with sample requests, not in a signed-in broker.

## Promoted

2026-12-21, at Dan's word: broker only (ba6d468 to e762b05). The wallet also had a staged change, not promoted. Checked on browserid.me: the dialog is titled BrowserID, /authorize and /consent carry the new cards and the policy pins their scripts.
