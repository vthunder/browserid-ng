---
# browserid-ng-qh7n
title: 'Protocol v2 cutover: preflight against production state'
status: completed
type: task
priority: normal
created_at: 2026-12-07T15:40:07Z
updated_at: 2026-12-07T15:46:40Z
parent: browserid-ng-wx0s
---

Dan said ship (2026-12-07). Before pushing main, the upgrade was rehearsed against production's real state (a copy of the broker database; surveys of mingo, pay, bsky). Gaps found and their fixes:

- [x] Broker: v1 tenant rows kept an untyped key, so /domains showed a wrong record. Startup now replaces such keys and puts the domain back to pending DNS (replace_v1_tenant_keys, sqlite test).
- [x] Broker host: move /data/broker-key.json aside before the deploy (v2 refuses a v1 key file).
- [x] mingo: new MINGO_IDP_SECRET and MINGO_POSTER_SECRET (v1 seeds are silently reused as ML-DSA seeds); clear poster_warrants.
- [x] sbo-daemon: the anchor is a setting (SBO_GENESIS_BLOCK / SBO_GENESIS_HASH), a change wipes state and snapshots, [attest] off (mingo v2).
- [x] Rehearsed: genesis through TurboDA to Avail and a v2 daemon syncing it; pay's policy layer and contribution on that chain.
- [x] Runbook: cutover notes, 'Production runbook'.
- [x] bsky-bridge: new IDP_SECRET (same silent reuse).
- [x] pay, judge: done at the cutover (pay layer on the new genesis; pay and judge approved under sandmill.org addresses and writing to the chain, see below). Whether the v1 credential files and old databases were deleted is not recorded here.
- [x] Final SDK versions (agent 2.0.0, gate 0.12.0, mcp-auth 0.7.0, wallet 0.7.0; dependency ranges still say -rc.1, tidy after).
- [x] mcp-demo BROWSERID_CREDENTIAL re-provision.
- [x] Dan's ~/.sbo keyring and ~/secure-backup sys key are Ed25519: new sys key.

## Cutover done 2026-12-07

Production is on v2 (broker, wallet, mcp-demo, mingo on the new genesis at block 4244059, pay layer, bsky bridge); all four DNS records attester-signed. The broker key lives at /data/broker-key-v2.json (the v1 file was left in place and is refused); mcp-demo runs without a credential.

Left:
- [x] pay and judge approved (under sandmill.org addresses) and writing to the chain
- [x] (Not removing: kept and turned into staging, browserid-ng-poco) Remove rehearsal apps (id-v2, mingo-v2, da-v2), v2-image workflows, deploy/rehearsal-daemon, dsp.fyi records
- Tidy `-rc.1` dependency ranges and pay lockfiles: still there on 2026-12-10, moved to browserid-ng-80cx
- Verify the guestbook and python MCP demos against v2: moved to browserid-ng-80cx
- Follow-ups (the npm publish 404 is gone: publish runs are green in browserid-ng and browserid-bsky on 2026-12-10; the rest moved to browserid-ng-80cx): release.yml npm publish 404; tenant admin locked out when every address is at the tenant domain; hosted sign-in through the proxy not covered by e2e; stale mingo live-test/seed; agents provisioned before v2 re-provision (github-mcp)

## Summary of Changes

The upgrade was rehearsed against a copy of production's state, the gaps fixed, and production cut over to v2 on 2026-12-07. Leftovers moved to browserid-ng-80cx. Closed 2026-12-10.
