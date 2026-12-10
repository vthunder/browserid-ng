---
# browserid-ng-hzzw
title: 'Google/Bluesky: issue nothing until the device is on the account'
status: scrapped
type: task
priority: deferred
created_at: 2026-12-08T09:22:19Z
updated_at: 2026-12-10T08:39:20Z
---

Dan's decision 2026-12-07 (bean zjyw): as a separate tightening step, the broker as issuer should issue nothing for a bridge-proven address until the device is enrolled, as it now does for a mailed code.

Today: a Google or Bluesky proof records the mint grant at once (oidc.rs attach_verified, handle_claim.rs); the dialog gets certs, then runs the add-this-browser step using those certs as the identity proof, and drops them if the person cancels. So the hold exists in our clients but not on the server.

What it would take:
- attach_verified / complete_handle_claim record the grant only when the proof meets the account's add-a-device rule; otherwise answer {enrolled:false, account, has_password} (for Google this travels through the resume page's BroadcastChannel message).
- The client runs the add-this-browser step before issuance and spends its token at an admit call (generalise /wsapi/mailbox_admit to bridge proofs).
- Dialog and /device-authorize both; the dialog's proveIdentities path uses certs as the proof today and needs the session's proof instead.
- The reclaim table in attach_verified (same subject, password-backed, passwordless smtp, changed hands) keeps its meaning.

Worth deciding first: the gain is small. A bridge proof already proves the address at its provider, certs for an address do not open the account (that is the registry login), and this is the main path for Gmail users, so a mistake is costly. Recommend discussing before building.

Dan, 2026-12-08: not sure this is needed. Parked as something to think about later; do not build without a fresh decision.

## Reasons for Scrapping

Dan decided the opposite on 2026-12-09 (bean 2913): the fallback issues on proof of the address alone, for mailed codes, Google and Bluesky alike, and the account's add-a-device rule governs enrolment only. A browser not on the account gets a 24-hour cert.
