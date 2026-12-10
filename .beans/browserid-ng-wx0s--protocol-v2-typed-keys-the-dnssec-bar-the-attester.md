---
# browserid-ng-wx0s
title: 'Protocol v2: typed keys, the DNSSEC bar, the attester'
status: completed
type: epic
priority: normal
created_at: 2026-12-06T21:30:24Z
updated_at: 2026-12-07T14:07:49Z
---

Build plan: docs/plans/2026-12-06-key-agility-build-plan.md. Design: docs/plans/2026-12-06-key-agility-and-attester-design-sketch.md. Specs: docs/specs/browserid-ng-protocol-v2-patch.md, sbo specs/proposals/typed-keys-and-attester.md (sbo-npn3). Supersedes the reminders hd63 and 1k25.

Draft until Dan has reviewed the specs and the plan. Child beans per stage are not created yet.

- [x] Stage 0: spikes (ML-DSA end to end, RSA-PSS from the browser, algorithm 18 DNSSEC answer, real sizes)
- [x] Stage 1: attester
- [x] Stage 2: browserid-ng
- [x] Stage 3: sbo
- [x] Stage 4: mingo, browserid-pay, browserid-bsky
- [x] Stage 5: rehearsal and cutover (2026-12-07, bean qh7n)

## State 2026-12-07 (after Dan's go-ahead)

- v2 branches pushed in all five repos; sbo, mingo, pay and bsky pin browserid-ng 1a309f9 and sbo 91527dc by git revision.
- Attester live at attester.browserid.me (see 73rb). Its address and key are built into browserid-dnssec and in spec Appendix B.
- Rehearsal broker: id.dsp.fyi on the hobby host (sandmill-infra apps/hobby/id-v2.conf, image tag v2 from the v2-image workflow). Waiting on Dan to publish `_browserid.id.dsp.fyi` TXT.
- Next: once the record is live, run the stage 5 rehearsal (sign-in, a post, a key rotation) against it.

## 2026-12-07 rehearsal results

- Rotation on id.dsp.fyi: two keys published, statement accepted by the attester (after a fix: it had stored no typed key for the first record and denied the domain for an hour), broker switched to the second key, first key retired from the support document. Browser sign-in and the independent verifier pass at each step. Left: Dan removes the first key= from the TXT record.
- sbo local chain mode built. On it: pay and mingo genesis order fixed; the daemon's evidence refresh fixed (sbo-5exx); an agent issued by id.dsp.fyi posted end to end (scripts/v2-rehearsal/chain-post.mjs).
- Open for Dan: sbo-bu4o (checkpoint authority on a domain-certified repo), sbo-5exx review (relaxes an audit rule).

## Release checks on v2 (2026-12-07)

First run of release-candidate.yml against v2 in all five repos (by hand, no deploy). Fixed: serde_json advisories (all), SDK versions (agent 2.0.0, gate 0.12.0, mcp-auth 0.7.0, wallet 0.7.0, bsky agent-cli 0.3.0), sbo audit list (hickory's unused validator, via browserid-dnssec), mingo SBO_REV by full sha, pay Cargo.lock (had local path overrides), bsky bridge boot panic (broker keys now resolved on demand and re-resolved every ten minutes).

Order constraint for cutover: browserid-ng releases first (its release publishes agent 2.0.0); pay's and bsky's JS lockfiles can only then be regenerated, and their JS checks are red until that happens.

Prereleases published 2026-12-07 under the npm tag next (Dan approved): agent 2.0.0-rc.1, gate 0.12.0-rc.1, mcp-auth 0.7.0-rc.1, wallet 0.7.0-rc.1. pay and bsky depend on ^2.0.0-rc.1 and pass all release checks on v2. At cutover: set the final versions (2.0.0 etc.) before merging; bsky agent-cli is 0.3.0-rc.1, unpublished.

## mingo rehearsal on hosted apps (2026-12-07)

mingo-v2.dsp.fyi + da-v2.dsp.fyi (local chain) + id.dsp.fyi. Browser flow passes for an email identity and a new handle; node evidence refresh and checkpoints by name seen on chain. Findings and cutover to-dos are in the cutover notes (mingo rehearsal section). Open decision for Dan: how non-browser submitters (pay services, SDK, agents) pass the daemon's submit gate.

## Summary of Changes

Protocol v2 is in production in all five repos since 2026-12-07: typed keys, the DNSSEC bar, the attester. The v2 branches were deleted 2026-12-08 and the rehearsal apps became staging. Leftovers are in browserid-ng-80cx. Closed 2026-12-10.
