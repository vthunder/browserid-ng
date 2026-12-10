---
# browserid-ng-qc2z
title: 'Idea: passkey as a way to add a browser to the account'
status: draft
type: feature
priority: deferred
created_at: 2026-12-10T08:57:25Z
updated_at: 2026-12-10T08:57:25Z
---

Dan 2026-12-10: an idea to potentially consider later, not urgent. The web wallet's login key is already a non-extractable WebCrypto key in IndexedDB (keystore.js, registry-session.js), which is the only non-extractable storage a page has.

A passkey cannot be the login key itself: it signs WebAuthn's own structure and not our registry proof header, every signature needs a user gesture (the login key signs every registry call), the algorithms differ (ours RSA-PSS), and most passkeys sync across a person's devices, so they are not one browser.

What could work:
1. Passkey as an add-a-device proof at the registry's login, beside password, approval and identity proofs. On success the browser's ordinary login key is enrolled as today. Fixes eviction (cleared site data, Safari) and gives password-less accounts a phishing-resistant proof. Fits 'the key is the credential, tighten by key validity only'.
2. WebAuthn PRF to re-create or unwrap the login key after eviction without the server. Key bytes pass through script briefly; support is uneven. A later refinement of 1.
3. Passkey opens each session and a short-lived key signs the calls: the only variant that helps against script on the origin using the key, or a copied browser profile. Costs a prompt per session.

Not checked: the current state of Chrome's Device Bound Session Credentials (cookie sessions tied to a TPM key), the closest thing to hardware binding on the web. Related: dcgm (Safari eviction spike).
