---
# browserid-ng-qh7n
title: 'Protocol v2 cutover: preflight against production state'
status: in-progress
type: task
created_at: 2026-12-07T15:40:07Z
updated_at: 2026-12-07T15:40:07Z
parent: browserid-ng-wx0s
---

Dan said ship (2026-12-07). Before pushing main, the upgrade was rehearsed against production's real state (a copy of the broker database; surveys of mingo, pay, bsky). Gaps found and their fixes:

- [x] Broker: v1 tenant rows kept an untyped key, so /domains showed a wrong record. Startup now replaces such keys and puts the domain back to pending DNS (replace_v1_tenant_keys, sqlite test).
- [ ] Broker host: move /data/broker-key.json aside before the deploy (v2 refuses a v1 key file).
- [ ] mingo: new MINGO_IDP_SECRET and MINGO_POSTER_SECRET (v1 seeds are silently reused as ML-DSA seeds); clear poster_warrants.
- [ ] sbo-daemon: entrypoint keeps v1 state and a hard-coded v1 anchor; take the anchor from settings, wipe snapshots; [attest] names a name the new genesis lacks.
- [ ] bsky-bridge: new IDP_SECRET (same silent reuse).
- [ ] pay, judge: delete v1 credential files; decide what happens to custodian.db / cases.db; re-apply the pay policy layer on the new genesis; Dan approves each service again.
- [ ] Final SDK versions.
- [ ] mcp-demo BROWSERID_CREDENTIAL re-provision.
- [ ] Dan's ~/.sbo keyring and ~/secure-backup sys key are Ed25519: new sys key.
