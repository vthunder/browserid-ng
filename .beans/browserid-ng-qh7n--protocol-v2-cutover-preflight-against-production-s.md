---
# browserid-ng-qh7n
title: 'Protocol v2 cutover: preflight against production state'
status: in-progress
type: task
priority: normal
created_at: 2026-12-07T15:40:07Z
updated_at: 2026-12-07T15:46:40Z
parent: browserid-ng-wx0s
---

Dan said ship (2026-12-07). Before pushing main, the upgrade was rehearsed against production's real state (a copy of the broker database; surveys of mingo, pay, bsky). Gaps found and their fixes:

- [x] Broker: v1 tenant rows kept an untyped key, so /domains showed a wrong record. Startup now replaces such keys and puts the domain back to pending DNS (replace_v1_tenant_keys, sqlite test).
- [ ] Broker host: move /data/broker-key.json aside before the deploy (v2 refuses a v1 key file).
- [ ] mingo: new MINGO_IDP_SECRET and MINGO_POSTER_SECRET (v1 seeds are silently reused as ML-DSA seeds); clear poster_warrants.
- [x] sbo-daemon: the anchor is a setting (SBO_GENESIS_BLOCK / SBO_GENESIS_HASH), a change wipes state and snapshots, [attest] off (mingo v2).
- [x] Rehearsed: genesis through TurboDA to Avail and a v2 daemon syncing it; pay's policy layer and contribution on that chain.
- [x] Runbook: cutover notes, 'Production runbook'.
- [ ] bsky-bridge: new IDP_SECRET (same silent reuse).
- [ ] pay, judge: delete v1 credential files; decide what happens to custodian.db / cases.db; re-apply the pay policy layer on the new genesis; Dan approves each service again.
- [x] Final SDK versions (agent 2.0.0, gate 0.12.0, mcp-auth 0.7.0, wallet 0.7.0; dependency ranges still say -rc.1, tidy after).
- [ ] mcp-demo BROWSERID_CREDENTIAL re-provision.
- [ ] Dan's ~/.sbo keyring and ~/secure-backup sys key are Ed25519: new sys key.
